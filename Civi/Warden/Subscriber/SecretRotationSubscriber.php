<?php

declare(strict_types = 1);

namespace Civi\Warden\Subscriber;

use Civi\Api4\WardenProvider;
use Civi\Core\HookInterface;
use Civi\Core\Service\AutoService;
use Civi\Warden\Secret;
use Civi\Warden\Value;
use Psr\Log\LoggerInterface;

/**
 * Re-encrypts the stored client secrets under the newest CRED key, for System.rotateKey.
 *
 * @service
 * @internal
 */
final class SecretRotationSubscriber extends AutoService implements HookInterface {

  /**
   * Implements hook_civicrm_cryptoRotateKey().
   */
  public static function hook_civicrm_cryptoRotateKey(string $tag, LoggerInterface $log): void {
    if ($tag !== 'CRED') {
      return;
    }
    $providers = WardenProvider::get(FALSE)
      ->addSelect('id', 'client_secret')
      ->addWhere('client_secret', 'IS NOT EMPTY')
      ->execute();
    foreach ($providers as $provider) {
      $row = Value::row($provider);
      $id = Value::str($row['id'] ?? NULL);
      $token = Secret::rekey(Value::str($row['client_secret'] ?? NULL));
      if ($token === NULL) {
        continue;
      }
      WardenProvider::update(FALSE)
        ->addWhere('id', '=', (int) $id)
        ->addValue('client_secret', $token)
        ->execute();
      $log->info(sprintf('Updated the client secret of warden provider %s', $id));
    }
  }

}
