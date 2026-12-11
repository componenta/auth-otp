<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Tests;

use Componenta\Auth\AuthenticationAdmission;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticatorInterface;
use Componenta\Auth\Denied\UserDisabled;
use Componenta\Auth\Http\DeniedResponseFactory;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\Otp\Denied\InvalidCode;
use Componenta\Auth\Otp\OtpExtractor;
use Componenta\Auth\Otp\OtpPayload;
use Componenta\Auth\Otp\OtpReauthenticationVerifyHandler;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\AuthSessionPolicyProviderInterface;
use Componenta\Auth\Session\Http\AuthSessionGrantPublisher;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OtpReauthenticationVerifyHandlerTest extends TestCase
{
    /** @return iterable<string, array{bool, string, string}> */
    public static function refusedProofs(): iterable
    {
        yield 'active subject admission refused' => [true, 'current', 'user_disabled'];
        yield 'proof belongs to another subject' => [true, 'different', 'invalid_code'];
        yield 'credential rejected' => [true, 'denied', 'invalid_code'];
        yield 'session owner differs from request identity' => [false, 'current', 'invalid_code'];
    }

    #[DataProvider('refusedProofs')]
    public function testBindsProofToSessionAndRefusesRotationWithoutAdmission(
        bool $sameOwner,
        string $proofResult,
        string $reason,
    ): void {
        $uuid = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $otherId = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $identity = new readonly class($uuid) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $other = new readonly class($otherId) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $now = new DateTimeImmutable('2030-01-01T00:00:00Z');
        $session = new AuthSession(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abe'),
            $sameOwner ? $uuid : $otherId,
            new AuthenticationEvidence(['password']),
            1,
            $now,
            null,
            $now,
            $now->modify('+30 minutes'),
            $now->modify('+8 hours'),
        );
        $challenge = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abf');
        $evidence = new AuthenticationEvidence(['otp.email']);
        $result = match ($proofResult) {
            'current' => new AuthenticationResult($identity, evidence: $evidence),
            'different' => new AuthenticationResult($other, evidence: $evidence),
            'denied' => new AuthenticationResult(new InvalidCode()),
        };
        $authenticator = $this->createMock(AuthenticatorInterface::class);
        $authenticator->expects(self::exactly((int) $sameOwner))->method('attempt')->with(
            self::callback(static fn (OtpPayload $payload): bool => $payload->binding === $session->uuid->toString()
                && $payload->challengeId->equals($challenge)
                && $payload->purpose->value === 'reauthentication'
                && $payload->code === '123456'),
            self::anything(),
        )->willReturn($result);

        $eligible = $sameOwner && $proofResult === 'current';
        $identities = $this->createMock(IdentityProviderInterface::class);
        $identities->expects(self::exactly((int) $eligible))->method('findByUuid')->with($uuid)->willReturn($identity);
        $guard = $this->createMock(AuthenticationGuardInterface::class);
        $guard->expects(self::exactly((int) $eligible))->method('check')->with($identity, $evidence)->willReturn(new UserDisabled($uuid));
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('rotate');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $responses = new Psr17Factory();
        $handler = new OtpReauthenticationVerifyHandler(
            new OtpExtractor(),
            $authenticator,
            new AuthenticatedSessionIssuer(
                $sessions,
                $this->createStub(AuthSessionPolicyProviderInterface::class),
                new AuthenticationAdmission($identities, $guard),
            ),
            new AuthSessionGrantPublisher($sessions, $storage),
            new DeniedResponseFactory($responses),
            $responses,
        );
        $request = (new ServerRequest('POST', 'https://example.test/reauthenticate'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $session)
            ->withParsedBody(['challenge_id' => $challenge->toString(), 'code' => '123456']);

        $response = $handler->handle($request);

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($response->hasHeader('Set-Cookie'));
        self::assertSame(['error' => $reason], json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR));
    }
}
