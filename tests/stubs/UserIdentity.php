<?php

declare(strict_types=1);

namespace bizley\tests\stubs;

use yii\base\Component;
use yii\base\NotSupportedException;
use yii\web\IdentityInterface;

class UserIdentity extends Component implements IdentityInterface
{
    public static string $token = '';

    /**
     * @param int|string $id
     */
    public static function findIdentity($id): ?self
    {
        if ($id !== 'test') {
            return null;
        }

        return new self();
    }

    /**
     * @param mixed $token
     * @param null $type
     */
    public static function findIdentityByAccessToken($token, $type = null): ?self
    {
        if (static::$token !== $token) {
            return null;
        }

        return new self();
    }

    public function getId(): string
    {
        return 'test';
    }

    /**
     * @return string|void
     * @throws NotSupportedException
     */
    public function getAuthKey()
    {
        throw new NotSupportedException();
    }

    /**
     * @param string $authKey
     * @return bool|void
     * @throws NotSupportedException
     */
    public function validateAuthKey($authKey)
    {
        throw new NotSupportedException();
    }
}
