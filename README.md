# LSR Auth

`lsr/auth` supplies session-based authentication, ORM-backed users and user types, rights checks and route middleware for the Laser framework. Its namespace is `Lsr\Core\Auth`.

## Requirements

- PHP `>=8.4`.
- LSR interfaces `^0.3.4`, ORM `^0.3.7 || ^0.4` and routing `^0.3.1 || ^0.4 || ^0.5`. ORM 0.4 runtime and Core 0.6 development compatibility are new in **0.3.13 (unreleased)**; published 0.3.12 does not admit these versions.
- Nette DI and Nette Security `^3.2`.
- No PHP extensions are declared directly; ORM/database dependencies impose their own platform requirements. See [composer.json](composer.json).
- A configured LSR database/ORM environment, application session implementation and user/rights schema. The supplied migrations use MySQL-style InnoDB definitions.
- Framework serialization/wakeup integration uses `Lsr\Core\App` from `lsr/core`, which is not a direct requirement in this package's manifest. Supply core if using that integration.

## Installation

```sh
composer require lsr/auth
```

## Application integration

This package is not a complete login UI or a standalone identity server. Configure the application's persistence and session infrastructure before using the auth service:

1. Adapt and apply [migrations.neon](migrations.neon) through the application's migration workflow. It defines users, user types, rights and the user/user-type rights relations; Composer installation does not create these tables.
2. Provide an initialized `Lsr\Interfaces\SessionInterface` implementation and `Nette\Security\Passwords`.
3. Include [services.neon](services.neon) in the application's Nette DI configuration, or construct [`Lsr\Core\Auth\Services\Auth`](src/Services/Auth.php) with those services. The supplied configuration calls `init()` and exposes `parameters.auth.userClass` for a custom subclass of [`User`](src/Models/User.php). Preserve the column contract used by authentication, including `id_user`, `email` and `password`.
4. Initialize auth state for the current request before checking it. `init()` restores the user from the session's `usr` entry and reloads its database state. Session storage must be application-controlled: this value is serialized PHP user data, not a client-provided token.

The service API includes:

- `login($email, $password, $remember = false): bool`: checks the password with Nette Security, rehashes it when needed and stores the authenticated user in the session. Invalid credentials return `false`. `$remember` only asks the session for a 30 day lifetime (`SessionInterface::setParams()` in seconds); it is not a persistent login. For a remember-me cookie use the [remember-me service](#remember-me-persistent-login) and call `login()` without `$remember`.
- `register($email, $password, $name = ''): ?User`: hashes the password and inserts a user, returning the user or `null`; duplicate email raises `DuplicateEmailException`. Registration uses the host user type when available, so configure user types as part of application provisioning.
- `loggedIn()`, `getLoggedIn()`, `hasRight()` and `getRights()`: inspect authentication and rights. They follow the current session: when its `usr` entry differs from the one the user was resolved from (another request of a long-lived worker, a sign-out elsewhere), they call `init()` again first.
- `logout()`: removes the session user and clears the service's current user.

See [`User`](src/Models/User.php) and [`UserType`](src/Models/UserType.php) for individual and inherited rights behavior. Application-specific registration validation, CSRF handling, rate limiting and HTTP endpoints remain application responsibilities.

## Route middleware

[`Lsr\Core\Auth\Middleware\LoggedIn`](src/Middleware/LoggedIn.php) refreshes auth state and requires a logged-in user. Its `rights` array combines top-level entries with AND and nested arrays with OR. For example, `['users.read', ['users.edit', 'admin']]` requires `users.read` and at least one of the other two rights.

[`LoggedOut`](src/Middleware/LoggedOut.php) restricts a route to unauthenticated users. Both middleware classes use `DispatchBreakException` redirects rather than returning JSON authentication errors. Configure the exception response factory and an application dispatcher that handles these exceptions. `LoggedIn` expects an `Lsr\Core\Requests\Request`; optional session injection enables flash messages.

## Remember-me (persistent login)

Optional and off by default: nothing in the package uses it until the application builds a `Lsr\Core\Auth\RememberMe\RememberMeService`. It has no HTTP part: the application reads, sets and deletes the cookie and signs the user in. Design: split token with rotation and replay detection (selector/validator, as in Jaspan's "improved persistent login cookie").

- **Cookie value** `selector:validator` (32 + 64 lowercase hex characters). Name, path, `Max-Age`, `HttpOnly`, `Secure` and `SameSite` are the application's choice; recommended `HttpOnly`, `Secure` in production, `SameSite=Lax`, `Max-Age` = `IssuedToken::$expiresAt` / `SignedIn::$cookieExpiresAt` minus now. `CookieJar::set()` accepts `sameSite` since `lsr/core` / `lsr/interfaces` with the `sameSite` parameter.
- **At rest** only `sha256(validator)` is stored (`validator_hash`), compared with `hash_equals`; `selector` is unique. A copy of the table does not reveal usable cookies. The device label is derived from the User-Agent only ("Safari on macOS"); no IP address is stored.
- **Rotation on every use.** `consume()` swaps the validator with one atomic `UPDATE ... WHERE selector = ? AND validator_hash = <presented>` (compare-and-swap in `RememberTokenStore::rotate()`), safe across RoadRunner workers; only the request that wins gets a new cookie (`SignedIn::$cookieValue`). A parallel request that still carries the previous validator within the **grace window (60 s)** is signed in without a cookie (`SignedIn::$cookieValue === null`): leave the browser's cookie alone.
- **Theft detection.** A known selector with a validator that is neither the current nor the in-grace previous one returns `Replayed`: **all** tokens of that user are deleted and a PSR-3 warning is logged (`user`, `selector`, `revoked` plus your `$logContext`, e.g. the IP; never a validator). Delete the cookie and tell the user on the next login. Unknown, malformed or expired cookies return `Invalid`: delete the cookie.
- **Lifetimes** (`RememberMeConfig`): 30 days idle (slides on every rotation) and 90 days absolute since creation (a rotation never extends past it), grace 60 s. Expired rows are deleted when presented and by `purgeExpired()`.

```php
$service = new RememberMeService(
    new DatabaseRememberTokenStore(),               // table 'user_tokens', main lsr/db connection
    new RememberMeConfig(),                         // 30 d idle, 90 d absolute, 60 s grace
    $logger,                                        // PSR-3, receives the replay warning
);

// Login with the "remember me" box ticked (call Auth::login() WITHOUT $remember):
$token = $service->issue($user->id, $request->getHeaderLine('User-Agent'));
// set cookie "rememberme" = $token->cookieValue until $token->expiresAt

// A request without a signed-in user:
$result = $service->consume($cookies['rememberme'], ['ip' => $ip]);
match (true) {
    $result instanceof SignedIn => /* load user $result->userId, sign in; if $result->cookieValue !== null set the cookie */,
    default                     => /* Replayed or Invalid: delete the cookie (Replayed: also flash a notice) */,
};

$service->revoke($cookieValue);                      // logout of this device
$service->revokeAll($userId);                        // log out everywhere, password change or reset
$service->revokeAll($userId, RememberMeService::selectorFromCookie($cookieValue)); // ... keep this device
$service->devices($userId);                          // list of RememberDevice (selector, label, created, last used, expires)
$service->revokeDevice($userId, $selector);          // revoke one device of that user
$service->purgeExpired();                            // scheduled job, daily
```

Apps with their own persistence implement `RememberTokenStore` (`rotate()` must be one atomic compare-and-swap). Optional `Psr\Clock\ClockInterface` and an `AuthLifecycleHookInterface` can be passed to the service; the hook sees `remember_issue`, `remember_consume` (outcomes `rotated`, `grace`, `replayed`, `expired`, `invalid`) and `remember_revoke`.

Table: [migrations.remember-me.neon](migrations.remember-me.neon) (not loaded by the package, copy it into the application's migrations). Columns: `id_token`, `id_user` (FK, cascade), `selector char(32) UNIQUE`, `validator_hash char(64)`, `prev_validator_hash char(64) NULL`, `rotated_at`, `created_at`, `last_used_at`, `expire` (all UTC `datetime`, written by PHP), `label varchar(255)`. The table name is the store's first constructor argument. An existing `user_tokens(token, validator)` table with bcrypt validators is not compatible: drop or truncate it when switching (everybody signs in once again).

## Development

CI runs on PHP 8.4 and 8.5. Install development dependencies and run the same three checks locally:

```sh
composer install --prefer-dist --no-interaction --no-progress
composer cs
vendor/bin/phpstan analyse --no-progress
vendor/bin/phpunit --no-coverage
```

[`phpunit.xml`](phpunit.xml) loads the lifecycle, middleware, login and user-type rights regression tests and the remember-me tests. Lifecycle and middleware tests use test doubles; rights, login and remember-me tests use an in-memory SQLite database through `pdo_sqlite`. No external services are needed. The development dependency on `lsr/core` supplies framework types for [`phpstan.neon`](phpstan.neon), without requiring a sibling checkout.

Run `composer cs` to check PHP coding style and `composer cs:fix` (or `composer cbf`) to apply fixes with PHP CS Fixer. The rules and source paths are defined in [.php-cs-fixer.php](.php-cs-fixer.php).

## AI coding assistance

See [LSR Skills](https://github.com/Heroyt/lsr-skills) for AI agent skills for working with the LSR framework.

## License

Licensed under the [MIT License](LICENSE).
