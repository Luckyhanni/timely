import test from 'node:test';
import assert from 'node:assert/strict';
import { nfcAction,recentBooking,pauseShortfall } from '../lib/nfc.js';

test('work chip starts and ends a workday, including during a break',()=>{
  assert.equal(nfcAction('work',{}),'checkin');
  assert.equal(nfcAction('work',{check_in:1}),'checkout');
  assert.equal(nfcAction('work',{check_in:1},[{start:2}]),'checkout');
  assert.equal(nfcAction('work',{check_in:1,check_out:3}),null);
});
test('pause chip toggles only while working',()=>{
  assert.equal(nfcAction('pause',{}),null);
  assert.equal(nfcAction('pause',{check_in:1}),'break-start');
  assert.equal(nfcAction('pause',{check_in:1},[{start:2}]),'break-end');
  assert.equal(nfcAction('pause',{check_in:1},[{start:2,end:3}]),'break-start');
  assert.equal(nfcAction('pause',{check_in:1,check_out:3}),null);
});
test('double scans are blocked for fifteen seconds',()=>{
  const now=100000;
  assert.equal(recentBooking({check_in:new Date(now-14999)},[],now),true);
  assert.equal(recentBooking({check_in:new Date(now-15000)},[],now),false);
  assert.equal(recentBooking({},[{start:new Date(now-60000),end:new Date(now-500)}],now),true);
  assert.equal(recentBooking({},[],now),false);
});
test('missing pause is a separate calculation, with a higher statutory threshold',()=>{
  assert.equal(pauseShortfall(510,0),30);
  assert.equal(pauseShortfall(510,10),20);
  assert.equal(pauseShortfall(510,30),0);
  assert.equal(pauseShortfall(510,60),0);
  assert.equal(pauseShortfall(600,30),15);
  assert.equal(pauseShortfall(360,0,0),0);
  assert.equal(pauseShortfall(361,0,0),30);
  assert.equal(pauseShortfall(0,0),0);
});
