<?php

declare(strict_types=1);

namespace bizley\tests\stubs;

use bizley\jwt\JwtHttpBearerAuth;
use yii\rest\Controller;

class TestAuthController extends Controller
{
    /**
     * @var array{auth?: mixed, throwException?: bool}
     */
    public array $filterConfig = [];

    public function behaviors(): array
    {
        return [
            'authenticator' => array_merge(
                ['class' => JwtHttpBearerAuth::class],
                $this->filterConfig
            )
        ];
    }

    public function actionFiltered(): ?string
    {
        /** @var string|null $id */
        $id = \Yii::$app->user->id;

        return $id;
    }
}
