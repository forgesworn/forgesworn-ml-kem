import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_DK_BYTES,
  ML_KEM_768_EK_BYTES,
  ML_KEM_768_SS_BYTES,
  initMlKemWasm,
  mlKem768CheckEk,
  mlKem768Decaps,
  mlKem768DecapsFromSeed,
  mlKem768Encaps,
  mlKem768Keygen,
  mlKem768KeygenFromSeed,
  mlKemBackend,
  pureCheckEk,
  pureDecaps,
  pureEncapsDeterministic,
  pureKeygenFromSeed,
  sha3_256,
} from '../dist/index.js'

function unhex(s) {
  return new Uint8Array(Buffer.from(s, 'hex'))
}

function toHex(u8) {
  return Buffer.from(u8).toString('hex')
}

test('WASM backend activates and matches NIST ACVP ML-KEM-768 vectors against pure TS', async () => {
  const ok = await initMlKemWasm()
  assert.equal(ok, true)
  assert.equal(mlKemBackend(), 'wasm')

  const kg = JSON.parse(readFileSync(new URL('../../conformance/vectors/ML-KEM-keyGen-FIPS203/internalProjection.json', import.meta.url), 'utf8'))
  const g768 = kg.testGroups.find(g => g.parameterSet === 'ML-KEM-768')
  for (const tc of g768.tests) {
    const d = unhex(tc.d)
    const z = unhex(tc.z)
    const w = mlKem768KeygenFromSeed(d, z)
    const p = pureKeygenFromSeed(d, z)
    assert.equal(toHex(w.ek), tc.ek.toLowerCase())
    assert.equal(toHex(w.dk), tc.dk.toLowerCase())
    assert.deepEqual(w.ek, p.ek)
    assert.deepEqual(w.dk, p.dk)
  }

  const ed = JSON.parse(readFileSync(new URL('../../conformance/vectors/ML-KEM-encapDecap-FIPS203/internalProjection.json', import.meta.url), 'utf8'))
  for (const g of ed.testGroups.filter(x => x.parameterSet === 'ML-KEM-768')) {
    if (g.function === 'encapsulation') {
      for (const tc of g.tests) {
        const ek = unhex(tc.ek)
        const m = unhex(tc.m)
        const w = mlKem768Encaps(ek, m)
        const p = pureEncapsDeterministic(ek, m)
        assert.equal(toHex(w.ct), tc.c.toLowerCase())
        assert.equal(toHex(w.ss), tc.k.toLowerCase())
        assert.deepEqual(w.ct, p.ct)
        assert.deepEqual(w.ss, p.ss)
      }
    } else if (g.function === 'decapsulation') {
      for (const tc of g.tests) {
        const dk = unhex(tc.dk)
        const ct = unhex(tc.c)
        const w = mlKem768Decaps(dk, ct)
        const p = pureDecaps(dk, ct)
        assert.equal(toHex(w), tc.k.toLowerCase())
        assert.deepEqual(w, p)
      }
    } else if (g.function === 'encapsulationKeyCheck') {
      for (const tc of g.tests) {
        const ek = unhex(tc.ek)
        assert.equal(mlKem768CheckEk(ek), tc.testPassed)
        assert.equal(pureCheckEk(ek), tc.testPassed)
      }
    }
  }
})

test('Random roundtrips, decapsFromSeed, implicit rejection, and invalid ek rejection', () => {
  for (let i = 0; i < 32; i++) {
    const { ek, dk, seed } = mlKem768Keygen()
    assert.equal(ek.length, ML_KEM_768_EK_BYTES)
    assert.equal(dk.length, ML_KEM_768_DK_BYTES)
    const { ct, ss } = mlKem768Encaps(ek)
    assert.equal(ct.length, ML_KEM_768_CT_BYTES)
    assert.equal(ss.length, ML_KEM_768_SS_BYTES)
    assert.deepEqual(mlKem768Decaps(dk, ct), ss)
    assert.deepEqual(mlKem768DecapsFromSeed(seed, ct), ss)
    assert.deepEqual(pureDecaps(dk, ct), ss)

    const badCt = ct.slice()
    badCt[i * 19 % badCt.length] ^= 0x40
    assert.deepEqual(mlKem768Decaps(dk, badCt), pureDecaps(dk, badCt))
    assert.deepEqual(mlKem768DecapsFromSeed(seed, badCt), pureDecaps(dk, badCt))
    assert.notDeepEqual(mlKem768Decaps(dk, badCt), ss)
  }

  // Non-canonical coefficient 3329 rejected in both backends
  const { ek } = mlKem768Keygen()
  const badEk = ek.slice()
  badEk[0] = 0x01
  badEk[1] = (badEk[1] & 0xf0) | 0x0d
  assert.equal(mlKem768CheckEk(badEk), false)
  assert.equal(pureCheckEk(badEk), false)
  assert.throws(() => mlKem768Encaps(badEk))
  assert.throws(() => pureEncapsDeterministic(badEk, new Uint8Array(32)))

  // SHA3-256 empty matches FIPS 202
  assert.equal(toHex(sha3_256([])), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a')
})
