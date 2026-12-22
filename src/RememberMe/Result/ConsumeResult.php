<?php

declare(strict_types=1);

namespace Lsr\Core\Auth\RememberMe\Result;

use Lsr\Core\Auth\RememberMe\RememberMeService;

/**
 * Outcome of {@see RememberMeService::consume()}: {@see SignedIn}, {@see Replayed} or
 * {@see Invalid}. Anything but {@see SignedIn} means the presented cookie is useless: the caller deletes it.
 */
interface ConsumeResult
{
}
