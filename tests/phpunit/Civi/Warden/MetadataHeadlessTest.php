<?php

declare(strict_types = 1);

namespace Civi\Warden;

use Civi\Api4\Warden;
use Civi\Api4\WardenAudit;
use Civi\Api4\WardenIdentity;
use Civi\Api4\WardenProvider;
use Civi\Api4\WardenSession;
use Civi\Test;
use Civi\Test\HeadlessInterface;
use PHPUnit\Framework\TestCase;

/**
 * Public metadata callbacks used by schemas and APIv4 discovery.
 *
 * @group headless
 */
final class MetadataHeadlessTest extends TestCase implements HeadlessInterface {

  public function setUpHeadless(): Test\CiviEnvBuilder {
    return Test::headless()
      ->install(['org.civicrm.search_kit', 'org.civicrm.afform', 'authx', 'standaloneusers'])
      ->installMe(__DIR__)
      ->apply();
  }

  public function testOptionCallbacksExposeEverySupportedValue(): void {
    self::assertSame(
      [Options::MODE_DISABLED, Options::MODE_OPTIONAL, Options::MODE_REQUIRED],
      array_keys(Options::modes()),
    );
    self::assertSame(
      [Options::PROVISION_NEVER, Options::PROVISION_ON],
      array_keys(Options::provisionPolicies()),
    );
    self::assertSame(
      [Options::LINK_NEVER, Options::LINK_VERIFIED_EMAIL],
      array_keys(Options::linkPolicies()),
    );
    self::assertSame(
      [Options::ROLE_SYNC_OFF, Options::ROLE_SYNC_PROVISION, Options::ROLE_SYNC_EVERY_LOGIN],
      array_keys(Options::roleSyncModes()),
    );
    self::assertSame(
      [Options::PROFILE_SYNC_OFF, Options::PROFILE_SYNC_EVERY_LOGIN],
      array_keys(Options::profileSyncModes()),
    );
    self::assertSame(
      [
        Options::EVENT_LOGIN_SUCCESS,
        Options::EVENT_LOGIN_FAILURE,
        Options::EVENT_LOGIN_DENIED,
        Options::EVENT_PROVISIONED,
        Options::EVENT_RELINK_REFUSED,
        Options::EVENT_RATE_LIMITED,
        Options::EVENT_LOGOUT,
        Options::EVENT_BACKCHANNEL_LOGOUT,
        Options::EVENT_SESSION_REVOKED,
      ],
      array_keys(Options::auditEvents()),
    );
  }

  public function testApiFactoriesAndPermissionsAreNarrow(): void {
    self::assertSame(['administer warden'], Warden::permissions()['default']);
    self::assertSame(['administer warden'], WardenProvider::permissions()['default']);
    self::assertSame(['administer warden'], WardenIdentity::permissions()['default']);
    self::assertSame(['administer warden'], WardenSession::permissions()['default']);
    self::assertSame(
      [['administer warden', 'view warden log']],
      WardenAudit::permissions()['get'],
    );

    self::assertFalse(Warden::prune(FALSE)->getCheckPermissions());
    $pruned = Warden::prune(FALSE)->setDays(1)->execute()->single();
    self::assertSame(0, $pruned['deleted'] ?? NULL);
    self::assertSame(0, $pruned['audit_deleted'] ?? NULL);
    self::assertSame(0, $pruned['sessions_deleted'] ?? NULL);
    self::assertFalse(Warden::getFields(FALSE)->getCheckPermissions());
  }

  /**
   * The API Explorer and SearchKit describe the entities with the user's own
   * permissions, and one refusal fails the whole page.
   */
  public function testEveryCivicrmUserMayDescribeTheEntities(): void {
    $permissionClass = \CRM_Core_Config::singleton()->userPermissionClass;
    $saved = $permissionClass->permissions;
    $permissionClass->permissions = ['access CiviCRM'];
    try {
      foreach (['Warden', 'WardenAudit', 'WardenIdentity', 'WardenProvider', 'WardenSession'] as $entity) {
        self::assertNotEmpty(civicrm_api4($entity, 'getActions')->getArrayCopy(), $entity);
        civicrm_api4($entity, 'getFields');
      }
      foreach (['WardenAudit', 'WardenIdentity', 'WardenProvider', 'WardenSession'] as $entity) {
        try {
          civicrm_api4($entity, 'get');
          self::fail("{$entity}.get was not denied");
        }
        catch (\Civi\API\Exception\UnauthorizedException) {
          // Describing an entity opens none of its data.
          $this->addToAssertionCount(1);
        }
      }
    }
    finally {
      $permissionClass->permissions = $saved;
    }
  }

}
