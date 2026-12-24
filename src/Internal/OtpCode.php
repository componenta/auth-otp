<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Internal;

/** @internal */
final class OtpCode
{
    public static function assertLength(int $digits): void
    {
        if ($digits < 6 || $digits > 8) {
            throw new \InvalidArgumentException('OTP digits must be 6-8.');
        }
    }

    public static function assertValid(#[\SensitiveParameter] string $code): void
    {
        self::assertLength(strlen($code));
        if (strspn($code, '0123456789') !== strlen($code)) {
            throw new \InvalidArgumentException('OTP code is invalid.');
        }
    }
}
