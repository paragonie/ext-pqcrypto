<?php
declare(strict_types=1);
namespace PQCrypto\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhp;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use SensitiveParameter;

final class SensitiveParameterTest extends TestCase
{
    /** @return array<string, array{string, string}> */
    public static function secretInputProvider(): array
    {
        $cases = [];
        foreach (['MLKem512', 'MLKem768', 'MLKem1024', 'XWing'] as $algo) {
            $cases["{$algo}::keypairFromSeed"] = ["PQCrypto\\{$algo}", 'keypairFromSeed'];
            $cases["{$algo}\\DecapsulationKey::fromBytes"] = ["PQCrypto\\{$algo}\\DecapsulationKey", 'fromBytes'];
        }
        foreach (['MLDSA44', 'MLDSA65', 'MLDSA87'] as $algo) {
            $cases["{$algo}::keypairFromSeed"] = ["PQCrypto\\{$algo}", 'keypairFromSeed'];
            $cases["{$algo}\\SigningKey::fromBytes"] = ["PQCrypto\\{$algo}\\SigningKey", 'fromBytes'];
        }
        $cases['SLHDSA::importSigningKey'] = ['PQCrypto\\SLHDSA', 'importSigningKey'];
        return $cases;
    }

    #[DataProvider('secretInputProvider')]
    #[RequiresPhp('>= 8.2.0')]
    public function testSecretInputIsSensitive(string $class, string $method): void
    {
        $param = (new ReflectionMethod($class, $method))->getParameters()[0];
        $this->assertCount(1, $param->getAttributes(SensitiveParameter::class));
    }
}
