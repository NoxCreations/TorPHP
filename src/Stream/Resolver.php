<?php

declare(strict_types=1);

namespace Torv3\Stream;

use Torv3\TorException;

/**
 * Decode a RELAY_RESOLVED payload into IP addresses or hostnames.
 *
 * tor-spec.txt §6.4: every answer is (type, length, value, TTL[4]).
 */
final class Resolver
{
    public const ANSWER_HOSTNAME = 0x00;
    public const ANSWER_IPV4 = 0x04;
    public const ANSWER_IPV6 = 0x06;
    public const ANSWER_ERROR_TRANSIENT = 0xF0;
    public const ANSWER_ERROR_NONTRANSIENT = 0xF1;

    private const MAX_BYTES = 65536;
    private const MAX_ANSWERS = 64;
    private const MAX_HOSTNAME = 255;

    /**
     * @return string[]
     */
    public static function parse(string $payload): array
    {
        if (strlen($payload) > self::MAX_BYTES) {
            throw new TorException('RELAY_RESOLVED payload exceeded the size limit');
        }

        $answers = [];
        $offset = 0;
        $length = strlen($payload);

        while ($offset < $length) {
            if (count($answers) >= self::MAX_ANSWERS) {
                throw new TorException('RELAY_RESOLVED returned too many answers');
            }
            if ($offset + 2 > $length) {
                throw new TorException('Truncated RELAY_RESOLVED answer');
            }

            $type = ord($payload[$offset]);
            $size = ord($payload[$offset + 1]);
            $offset += 2;

            if ($offset + $size + 4 > $length) {
                throw new TorException('Truncated RELAY_RESOLVED answer');
            }

            $value = substr($payload, $offset, $size);
            $offset += $size + 4; // every answer carries a 4-byte TTL

            if ($type === self::ANSWER_IPV4) {
                if ($size !== 4) {
                    throw new TorException('Malformed IPv4 answer in RELAY_RESOLVED');
                }
                $answer = inet_ntop($value);
            } elseif ($type === self::ANSWER_IPV6) {
                if ($size !== 16) {
                    throw new TorException('Malformed IPv6 answer in RELAY_RESOLVED');
                }
                $answer = inet_ntop($value);
            } elseif ($type === self::ANSWER_HOSTNAME) {
                if ($size > self::MAX_HOSTNAME) {
                    throw new TorException('RELAY_RESOLVED hostname is too long');
                }
                $answer = $value;
            } elseif ($type === self::ANSWER_ERROR_TRANSIENT) {
                throw new TorException('Exit relay reported a transient resolution failure');
            } elseif ($type === self::ANSWER_ERROR_NONTRANSIENT) {
                throw new TorException('Exit relay reported a nontransient resolution failure');
            } else {
                throw new TorException(sprintf('Unknown RELAY_RESOLVED answer type 0x%02x', $type));
            }

            if ($answer === false) {
                throw new TorException('Malformed address in RELAY_RESOLVED');
            }
            $answers[] = $answer;
        }

        if ($answers === []) {
            throw new TorException('Exit relay returned no answers');
        }

        return $answers;
    }
}
