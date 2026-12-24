<?php

declare(strict_types=1);

use bizley\jwt\JwtTools;

return [
    'components' => [
        'jwt' => [
            'class' => JwtTools::class,
        ],
    ],
];
