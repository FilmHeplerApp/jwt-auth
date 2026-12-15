<?php

declare(strict_types=1);

namespace FilmHelper\JwtAuth\Session;

enum RotationStatus
{
    case Rotated;
    case NotFound;
    case SessionRevoked;
    case AlreadyRotated;
    case Expired;
}
