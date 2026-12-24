<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

use Componenta\Auth\Otp\Internal\OtpCode;

final readonly class OtpIssue implements \JsonSerializable
{
    public function __construct(
        public OtpChallenge $challenge,
        #[\SensitiveParameter]
        public string $code,
    ) {
        OtpCode::assertValid($code);
    }

    /** @return array{challengeId: string, code: string} */
    public function __debugInfo(): array
    {
        return [
            'challengeId' => $this->challenge->uuid->toString(),
            'code' => '[REDACTED]',
        ];
    }

    /** @return array{challengeId: string, code: string} */
    #[\Override]
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }
}
