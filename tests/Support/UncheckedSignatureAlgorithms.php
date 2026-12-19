<?php

declare(strict_types=1);

namespace Xzawed\Keycloak\Tests\Support;

use Xzawed\Keycloak\KeycloakConfig;

/**
 * A config whose `signatureAlgorithms` never went through the constructor's check — KeycloakConfig refuses `HS*` (and every
 * other name the validator cannot verify) at construction, so the validator's own HS refusal, a defence in depth, can only
 * be measured on a copy built this way. Test-only.
 */
final class UncheckedSignatureAlgorithms
{
    /** @param list<string> $algorithms */
    public static function on(KeycloakConfig $valid, array $algorithms): KeycloakConfig
    {
        $class = new \ReflectionClass(KeycloakConfig::class);
        $config = $class->newInstanceWithoutConstructor();
        // Reflection may initialise a readonly property that is still uninitialised — each is written exactly once here.
        foreach ($class->getProperties() as $property) {
            if (!$property->isStatic()) {
                $name = $property->getName();
                $property->setValue($config, $name === 'signatureAlgorithms' ? $algorithms : $property->getValue($valid));
            }
        }

        return $config;
    }
}
