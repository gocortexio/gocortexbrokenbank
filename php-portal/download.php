<?php
// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// GoCortex Broken Bank - eStatements Upload Portal: statement viewer
//
// INTENTIONALLY VULNERABLE: Local/Remote File Inclusion and path traversal
// (CWE-98 / CWE-22). The `file` parameter goes into an include() with no
// sanitisation. A plain name is looked up under statements/, so
// `?file=../../../../etc/passwd` reads arbitrary files. A value that starts
// with a URL scheme (`http://`, `https://`, `ftp://`, `data:`, `php://`) is
// included as given and, because allow_url_include is On in php.ini, a
// `?file=http://...` value includes and executes a remote PHP file. SAST flags
// the tainted include() directly.
$statementsDir = __DIR__ . '/statements/';
$file = isset($_GET['file']) ? $_GET['file'] : 'welcome.txt';

header('Content-Type: text/plain');

// Tainted path flows straight into include(). No realpath() containment
// check, and no check on the scheme or host of a URL.
if (preg_match('#^[A-Za-z][A-Za-z0-9+.-]*:#', $file)) {
    include $file;
} else {
    include $statementsDir . $file;
}
