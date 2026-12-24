<?php

declare(strict_types=1);

use bizley\tests\stubs;

return [
    'id' => 'test',
    'basePath' => dirname(__DIR__),
    'vendorPath' => dirname(__DIR__, 2) . '/vendor',
    'components' => [
        'user' => [
            'identityClass' => stubs\UserIdentity::class,
            'enableSession' => false,
        ],
        'request' => [
            'enableCookieValidation' => false,
            'scriptFile' => dirname(__DIR__) . '/index.php',
            'scriptUrl' => '/index.php',
        ],
    ],
    'controllerMap' => [
        'test-auth' => stubs\TestAuthController::class,
        'test-stub' => stubs\TestStubController::class,
        'test-stub2' => stubs\TestStub2Controller::class,
    ],
];
