<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * LDAP result codes (RFC 4511 appendix A plus the negative client side codes of the
 * common C API).
 */
enum LdapResultCode: int
{
    case Success = 0;
    case OperationsError = 1;
    case ProtocolError = 2;
    case TimeLimitExceeded = 3;
    case SizeLimitExceeded = 4;
    case CompareFalse = 5;
    case CompareTrue = 6;
    case AuthMethodNotSupported = 7;
    case StrongerAuthRequired = 8;
    case Referral = 10;
    case AdminLimitExceeded = 11;
    case UnavailableCriticalExtension = 12;
    case ConfidentialityRequired = 13;
    case SaslBindInProgress = 14;
    case NoSuchAttribute = 16;
    case UndefinedAttributeType = 17;
    case InappropriateMatching = 18;
    case ConstraintViolation = 19;
    case AttributeOrValueExists = 20;
    case InvalidAttributeSyntax = 21;
    case NoSuchObject = 32;
    case AliasProblem = 33;
    case InvalidDnSyntax = 34;
    case AliasDereferencingProblem = 36;
    case InappropriateAuthentication = 48;
    case InvalidCredentials = 49;
    case InsufficientAccessRights = 50;
    case Busy = 51;
    case Unavailable = 52;
    case UnwillingToPerform = 53;
    case LoopDetect = 54;
    case NamingViolation = 64;
    case ObjectClassViolation = 65;
    case NotAllowedOnNonLeaf = 66;
    case NotAllowedOnRdn = 67;
    case EntryAlreadyExists = 68;
    case ObjectClassModsProhibited = 69;
    case Other = 80;
    case ServerDown = -1;
    case LocalError = -2;
    case EncodingError = -3;
    case DecodingError = -4;
    case Timeout = -5;
    case AuthUnknown = -6;
    case FilterError = -7;
    case UserCancelled = -8;
    case ParamError = -9;
    case NoMemory = -10;
    case ConnectError = -11;
    case NotSupported = -12;
    case ControlNotFound = -13;
    case NoResultsReturned = -14;
    case MoreResultsToReturn = -15;
    case ClientLoop = -16;
    case ReferralLimitExceeded = -17;

    /**
     * True if the code indicates a lost or unusable transport.
     */
    public function isConnectionFailure(): bool
    {
        return match ($this) {
            self::ServerDown, self::ConnectError, self::Timeout => true,
            default => false,
        };
    }
}
