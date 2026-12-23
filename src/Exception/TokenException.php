<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Exception;

use RuntimeException;

abstract class TokenException extends RuntimeException
{
    final public function __construct(string $message = '')
    {
        parent::__construct($message === '' ? $this->reason() : $message);
    }

    abstract public function reason(): string;
}
