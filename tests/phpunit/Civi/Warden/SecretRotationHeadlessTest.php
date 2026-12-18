<?php

declare(strict_types = 1);

namespace Civi\Warden;

use Civi\Api4\System;
use Civi\Api4\WardenProvider;
use Civi\Test;
use Civi\Test\HeadlessInterface;
use Civi\Test\TransactionalInterface;
use PHPUnit\Framework\TestCase;

/**
 * System.rotateKey on stored client secrets.
 *
 * @group headless
 *
 * @covers \Civi\Warden\Secret
 * @covers \Civi\Warden\Subscriber\SecretRotationSubscriber
 */
final class SecretRotationHeadlessTest extends TestCase implements HeadlessInterface, TransactionalInterface {

  public function setUpHeadless(): Test\CiviEnvBuilder {
    return Test::headless()
      ->install(['org.civicrm.search_kit', 'org.civicrm.afform', 'authx', 'standaloneusers'])
      ->installMe(__DIR__)
      ->apply();
  }

  public function testRotateKeyMovesTheClientSecretToTheNewestKey(): void {
    $plaintext = 'unused-' . bin2hex(random_bytes(12));
    $provider = $this->provider(['name' => 'rotated_secret', 'client_secret' => $plaintext]);
    $public = $this->provider(['name' => 'public_client', 'issuer' => 'https://id.example.org/realms/public']);
    $before = self::storedSecret($provider->id);

    System::rotateKey(FALSE)->setTag('CRED')->execute();
    self::assertSame($before, self::storedSecret($provider->id), 'a secret under the newest key is left alone');

    /** @var \Civi\Crypto\CryptoRegistry $registry */
    $registry = \Civi::service('crypto.registry');
    $key = $registry->addSymmetricKey([
      'key' => random_bytes(32),
      'suite' => 'aes-cbc',
      'tags' => ['CRED'],
      'weight' => -100,
    ]);
    System::rotateKey(FALSE)->setTag('CRED')->execute();

    $after = self::storedSecret($provider->id);
    /** @var \Civi\Crypto\CryptoToken $crypto */
    $crypto = \Civi::service('crypto.token');
    self::assertSame($key['id'], $crypto->parse($after)['k'] ?? NULL);
    self::assertSame($plaintext, Secret::reveal($after));
    self::assertSame('', self::storedSecret($public->id));
  }

  private static function storedSecret(int $id): string {
    $row = WardenProvider::get(FALSE)->addSelect('client_secret')->addWhere('id', '=', $id)->execute()->single();
    self::assertIsArray($row);

    return Value::str($row['client_secret'] ?? NULL);
  }

  /**
   * @param array<string, mixed> $overrides
   */
  private function provider(array $overrides = []): Provider {
    $created = WardenProvider::create(FALSE)
      ->setValues(array_merge([
        'name' => 'secret_idp',
        'label' => 'Secret IdP',
        'issuer' => 'https://id.example.org/realms/main',
        'client_id' => 'civicrm',
        'scopes' => 'openid',
        'mode' => Options::MODE_OPTIONAL,
        'allowed_algorithms' => 'RS256',
        'is_active' => TRUE,
      ], $overrides))
      ->execute()
      ->single();

    self::assertIsArray($created);
    self::assertIsInt($created['id'] ?? NULL);
    $provider = ProviderRepository::find($created['id']);
    self::assertNotNull($provider);

    return $provider;
  }

}
