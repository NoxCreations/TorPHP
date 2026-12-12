<?php

declare(strict_types=1);

require __DIR__ . '/../autoload.php';

use Torv3\Http\RedirectPolicy;

$passed = 0;
$failed = 0;

function check(string $name, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
        echo "  PASS  {$name}\n";
    } else {
        $failed++;
        echo "  FAIL  {$name}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
}

check('301 is followed', RedirectPolicy::shouldFollow(301));
check('302 is followed', RedirectPolicy::shouldFollow(302));
check('303 is followed', RedirectPolicy::shouldFollow(303));
check('307 is followed', RedirectPolicy::shouldFollow(307));
check('308 is followed', RedirectPolicy::shouldFollow(308));
check('200 is not followed', !RedirectPolicy::shouldFollow(200));
check('304 is not followed', !RedirectPolicy::shouldFollow(304));

check('302 POST becomes GET', RedirectPolicy::nextMethod(302, 'POST') === 'GET');
check('303 PUT becomes GET', RedirectPolicy::nextMethod(303, 'PUT') === 'GET');
check('301 PATCH becomes GET', RedirectPolicy::nextMethod(301, 'PATCH') === 'GET');
check('302 GET stays GET', RedirectPolicy::nextMethod(302, 'GET') === 'GET');
check('302 HEAD stays HEAD', RedirectPolicy::nextMethod(302, 'HEAD') === 'HEAD');
check('307 POST stays POST', RedirectPolicy::nextMethod(307, 'POST') === 'POST');
check('308 PUT stays PUT', RedirectPolicy::nextMethod(308, 'PUT') === 'PUT');

$headers = [
    'Content-Type' => 'application/json',
    'content-length' => '7',
    'Authorization' => 'Bearer x',
    'X-Keep' => 'yes',
];
$stripped = RedirectPolicy::withoutBodyHeaders($headers);
check('Content-Type is removed after 302', !isset($stripped['Content-Type']));
check('Content-Length is removed case-insensitively', !isset($stripped['content-length']));
check('other headers survive', ($stripped['Authorization'] ?? null) === 'Bearer x' && ($stripped['X-Keep'] ?? null) === 'yes');

echo "\nPassed: {$passed}   Failed: {$failed}\n";
exit($failed === 0 ? 0 : 1);
