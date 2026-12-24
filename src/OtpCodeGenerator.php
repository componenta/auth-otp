<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

use Componenta\Auth\Otp\Internal\OtpCode;

final readonly class OtpCodeGenerator
{
    public function generate(int $digits): string
    {
        OtpCode::assertLength($digits);

        $max = (10 ** $digits) - 1;

        return str_pad(
            (string) random_int(0, $max),
            $digits,
            '0',
            STR_PAD_LEFT,
        );
    }
}
