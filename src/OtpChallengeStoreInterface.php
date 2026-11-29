<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

use Componenta\Identity\UuidInterface;

interface OtpChallengeStoreInterface
{
    /** Persists a challenge that is still unexpired when issuance completes, or throws. */
    public function issue(
        OtpChallenge $challenge,
        #[\SensitiveParameter]
        string $verifier,
        OtpConfig $config,
    ): void;

    /**
     * Serialize verification with the subject/purpose failure budget. Only
     * a recorded failed attempt spends that budget; lost claims do not.
     */
    public function verify(
        UuidInterface $challengeId,
        string $binding,
        #[\SensitiveParameter]
        string $verifier,
        OtpConfig $config,
    ): OtpVerification;

    /** Invalidates a proof while retaining the issuance history used by limits. */
    public function revoke(UuidInterface $challengeId): void;

    public function cleanup(int $limit = 1000): int;
}
