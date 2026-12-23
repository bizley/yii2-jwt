<?php

declare(strict_types=1);

namespace bizley\tests;

use PHPUnit\Framework\TestCase;
use yii\base\Controller;

abstract class AbstractBearerTestCase extends TestCase
{
    /**
     * @return array<mixed>
     */
    protected static function loadConfig(string $name): array
    {
        $config = require __DIR__ . '/config/' . $name . '.php';
        self::assertIsArray($config);

        return $config;
    }

    /**
     * @template T of Controller
     * @param class-string<T> $class
     * @return T
     */
    protected function createController(string $route, string $class): Controller
    {
        $result = \Yii::$app->createController($route);
        self::assertIsArray($result);
        self::assertInstanceOf($class, $result[0]);

        return $result[0];
    }
}
