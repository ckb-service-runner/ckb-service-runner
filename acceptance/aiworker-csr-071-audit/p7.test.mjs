// csr-071-audit phase 7: login slot, prompt.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read } from './lib.mjs';

test('the Argon2 slot is an owned permit', () => {
  assert.match(read('runner', 'src', 'web', 'auth.rs'), /acquire_owned/);
});

test('the password prompt starts no program', () => {
  assert.doesNotMatch(read('runner', 'src', 'password.rs'), /"stty"/);
});
