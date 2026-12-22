<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\Services;

use Lsr\Core\App;
use Lsr\Core\Auth\Dto\UserRow;
use Lsr\Core\Auth\Exceptions\DuplicateEmailException;
use Lsr\Core\Auth\Lifecycle\AuthLifecycleEvent;
use Lsr\Core\Auth\Lifecycle\AuthLifecycleHookInterface;
use Lsr\Core\Auth\Models\User;
use Lsr\Core\Auth\Models\UserType;
use Lsr\Core\Auth\RememberMe\RememberMeService;
use Lsr\Db\DB;
use Lsr\Interfaces\AuthInterface;
use Lsr\Interfaces\SessionInterface;
use Lsr\Logging\Exceptions\DirectoryCreationException;
use Lsr\Orm\Exceptions\ModelNotFoundException;
use Lsr\Orm\Exceptions\ValidationException;
use Nette\Security\Passwords;
use SensitiveParameter;
use Throwable;
use WeakMap;

/**
 * @template T of User
 * @implements AuthInterface<T>
 */
class Auth implements AuthInterface
{
    /** @var T|null */
    protected ?User $loggedIn = null;
    /**
     * The session `usr` value {@see $loggedIn} was resolved from; false before the first resolution.
     *
     * One instance serves every request of a long-lived worker. A session holding another value belongs to another
     * request (another user, or signed out), so the user is resolved again from it.
     */
    private string|false|null $resolvedFrom = false;
    private bool $resolving = false;
    /** @var WeakMap<object, AuthLifecycleHookInterface>|null */
    private static ?WeakMap $lifecycleHooks = null;

    /**
     * @param SessionInterface $session
     * @param Passwords $passwords
     * @param class-string<T> $userClass
     */
    public function __construct(
        private SessionInterface $session,
        private Passwords $passwords,
        private readonly string $userClass = User::class,
    ) {
    }

    public function setLifecycleHook(AuthLifecycleHookInterface $hook): static {
        self::$lifecycleHooks ??= new WeakMap();
        self::$lifecycleHooks[$this] = $hook;
        return $this;
    }

    public function __wakeup(): void {
        $session = App::getServiceByType(SessionInterface::class);
        assert($session !== null);
        $this->session = $session;
        $passwords = App::getServiceByType(Passwords::class);
        assert($passwords !== null);
        $this->passwords = $passwords;
        $this->init();
    }

    /**
     * Check if the user is logged in and populate the static variable
     *
     * @return void
     * @throws ModelNotFoundException
     * @throws ValidationException
     * @throws DirectoryCreationException
     */
    public function init(): void {
        $this->loggedIn = null;
        /** @var string|null $usr */
        $usr = $this->session->get('usr');
        $this->resolvedFrom = $usr;
        if (isset($usr)) {
            /** @var T|false $user */
            $user = unserialize($usr, ['allowed_classes' => true]);
            if ($user !== false) {
                $user->fetch(true);
                $this->setLoggedIn($user);
            }
        }
    }

    public function logout(): void {
        $startedAt = hrtime(true);
        $outcome = AuthLifecycleEvent::SUCCESS;
        $errorType = null;

        try {
            $this->session->delete('usr');
            $this->loggedIn = null;
            $this->resolvedFrom = null;
        } catch (Throwable $exception) {
            $outcome = AuthLifecycleEvent::ERROR;
            $errorType = $exception::class;
            throw $exception;
        } finally {
            $this->recordLifecycle(AuthLifecycleEvent::LOGOUT, $outcome, $startedAt, $errorType);
        }
    }

    /**
     * Try to log in a user
     *
     * @param string $email
     * @param string $password
     * @param bool $remember If true, ask the session for a 30 day lifetime ({@see SessionInterface::setParams()}).
     *                       This is not a persistent login: use {@see RememberMeService}
     *                       for a remember-me cookie.
     *
     * @return bool If the login was successful
     * @throws ValidationException
     */
    public function login(string $email, #[SensitiveParameter] string $password, bool $remember = false): bool {
        $startedAt = hrtime(true);
        $outcome = AuthLifecycleEvent::ERROR;
        $errorType = null;

        try {
            $user = DB::select(($this->userClass)::TABLE, 'id_user, email, password')
                ->where('[email] = %s', $email)
                ->cacheExpire('5 minutes') // Cache for a short time
                ->cacheTags($this->userClass::TABLE, 'users/login')
                ->fetchDto(UserRow::class);
            if ( ! isset($user)) {
                $outcome = AuthLifecycleEvent::INVALID_CREDENTIALS;
                return false; // User does not exist
            }
            if ( ! $this->passwords->verify($password, $user->password)) {
                $outcome = AuthLifecycleEvent::INVALID_CREDENTIALS;
                return false; // Invalid password
            }
            $loggedIn = ($this->userClass)::get($user->id_user);

            if ($this->passwords->needsRehash($user->password)) {
                $loggedIn->password = $this->passwords->hash($password);
                $loggedIn->save();
            }
            $this->setLoggedIn($loggedIn);
            if ($remember) {
                // The session lifetime is a number of seconds (3600 s * 24 h * 30 days), not a timestamp.
                $this->session->setParams(3600 * 24 * 30);
            }
            $outcome = AuthLifecycleEvent::SUCCESS;
            return true;
        } catch (Throwable $exception) {
            $errorType = $exception::class;
            throw $exception;
        } finally {
            $this->recordLifecycle(AuthLifecycleEvent::LOGIN, $outcome, $startedAt, $errorType);
        }
    }

    /**
     * Register a new user
     *
     * @param string $email
     * @param string $password
     * @param string $name
     *
     * @return T|null
     * @throws DuplicateEmailException
     */
    public function register(string $email, string $password, string $name = ''): ?User {
        $startedAt = hrtime(true);
        $outcome = AuthLifecycleEvent::FAILED;
        $errorType = null;

        try {
            $check = DB::select(($this->userClass)::TABLE, 'COUNT(*)')
                ->where('[email] = %s', $email)
                ->cacheExpire('5 minutes') // Cache for a short time
                ->cacheTags($this->userClass::TABLE, 'users/login')
                ->fetchSingle();
            if ($check > 0) {
                $outcome = AuthLifecycleEvent::DUPLICATE;
                throw new DuplicateEmailException('User with this email already exists');
            }

            $user = new ($this->userClass);
            $user->name = $name;
            $user->email = $email;
            $user->password = $this->passwords->hash($password);
            $user->type = UserType::getHostUserType() ?? (new UserType());
            if (property_exists($user, 'id_user_type')) {
                $user->id_user_type = $user->type->id ?? 1;
            }
            try {
                if ($user->insert()) {
                    $outcome = AuthLifecycleEvent::SUCCESS;
                    return $user;
                }
            } catch (ValidationException) {
                $outcome = AuthLifecycleEvent::INVALID;
                // TODO: Handle validation error
            }

            return null;
        } catch (Throwable $exception) {
            if ($outcome !== AuthLifecycleEvent::DUPLICATE) {
                $outcome = AuthLifecycleEvent::ERROR;
            }
            $errorType = $exception::class;
            throw $exception;
        } finally {
            $this->recordLifecycle(AuthLifecycleEvent::REGISTER, $outcome, $startedAt, $errorType);
        }
    }

    private function recordLifecycle(
        string $operation,
        string $outcome,
        int $startedAt,
        ?string $errorType,
    ): void {
        $hook = self::$lifecycleHooks[$this] ?? null;
        if ($hook === null) {
            return;
        }
        try {
            $hook->record(
                new AuthLifecycleEvent(
                    $operation,
                    $outcome,
                    (hrtime(true) - $startedAt) / 1_000_000_000,
                    $errorType,
                ),
            );
        } catch (Throwable) {
            // Lifecycle hooks must never affect authentication.
        }
    }

    public function loggedIn(): bool {
        return $this->current() !== null;
    }

    /**
     * @return T|null
     */
    public function getLoggedIn(): ?User {
        return $this->current();
    }

    /**
     * @param T $loggedIn
     *
     * @return static
     */
    public function setLoggedIn(User $loggedIn): static {
        $this->loggedIn = $loggedIn;
        $this->resolvedFrom = serialize($loggedIn);
        $this->session->set('usr', $this->resolvedFrom);
        return $this;
    }

    /**
     * Check if user is currently logged in and has specified right.
     *
     * @param non-empty-string $right
     *
     * @return bool
     */
    public function hasRight(string $right): bool {
        $user = $this->current();
        if ($user === null) {
            return false;
        }
        return $user->hasRight($right);
    }

    /**
     * Get all current user's rights
     *
     * @return string[]
     */
    public function getRights(): array {
        $user = $this->current();
        if ($user === null) {
            return [];
        }
        return $user->getRights();
    }

    /**
     * The user signed in to the current request's session.
     *
     * @return T|null
     */
    private function current(): ?User {
        // A subclass init() may read the user it is resolving; that read must not start another resolution.
        if (
            ! $this->resolving
            && ($this->resolvedFrom === false || $this->session->get('usr') !== $this->resolvedFrom)
        ) {
            $this->resolving = true;
            try {
                $this->init();
            } finally {
                $this->resolving = false;
            }
        }
        return $this->loggedIn;
    }
}
