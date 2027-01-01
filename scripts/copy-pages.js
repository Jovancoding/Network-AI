#!/usr/bin/env node
/**
 * Copies the web pages in lib/ next to the compiled code. tsc copies only
 * code, and the dashboards read their page from their own folder.
 * Part of `npm run build`.
 */
'use strict';
const fs = require('fs');
const path = require('path');

const from = path.join(__dirname, '..', 'lib');
const to = path.join(__dirname, '..', 'dist', 'lib');

for (const file of fs.readdirSync(from).filter((f) => f.endsWith('.html'))) {
  fs.copyFileSync(path.join(from, file), path.join(to, file));
}
