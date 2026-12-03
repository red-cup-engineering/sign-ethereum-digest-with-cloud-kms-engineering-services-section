import assert from "node:assert/strict";
import test from "node:test";
import { createCloudKmsSecp256k1Signer } from "../src/index.mjs";

const keyVersion = "projects/fixture/locations/global/keyRings/test/cryptoKeys/key/cryptoKeyVersions/1";
const address = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
const fixtureVectors = [
  {
    digest: "0x" + "01".padStart(64, "0"),
    der: "MEQCIGZz/60hR3QfBHcrb5IfC6avDB53/EOeZcNt7fQJLoiYAiBMGpcWUuCtqIASDvgCXnCf/yCAxKOargaNEu7QCbaMiQ==",
    serialized: "0x6673ffad2147741f04772b6f921f0ba6af0c1e77fc439e65c36dedf4092e88984c1a971652e0ada880120ef8025e709fff2080c4a39aae068d12eed009b68c891c",
  },
  {
    digest: "0x" + "03".padStart(64, "0"),
    der: "MEUCIQCk5O/IjAr6iTcyulp2/1tn3A8YzB+URs/Cz5H/lWYtzQIgfKf4fFyVsgo51eCYgyKYv47eU3gzuypC5o2mFYoo/rI=",
    serialized: "0xa4e4efc88c0afa893732ba5a76ff5b67dc0f18cc1f9446cfc2cf91ff95662dcd7ca7f87c5c95b20a39d5e098832298bf8ede537833bb2a42e68da6158a28feb21b",
  },
];

function fixtureSigner({ der, digest, expectedAddress = address }) {
  return createCloudKmsSecp256k1Signer({
    keyVersion,
    address: expectedAddress,
    accessToken: async () => "fixture-token",
    async fetchImpl(url, request) {
      assert.equal(url, `https://cloudkms.googleapis.com/v1/${keyVersion}:asymmetricSign`);
      assert.equal(request.method, "POST");
      assert.equal(request.headers.authorization, "Bearer fixture-token");
      assert.deepEqual(JSON.parse(request.body), {
        digest: { sha256: Buffer.from(digest.slice(2), "hex").toString("base64") },
      });
      return Response.json({ signature: der });
    },
  });
}

test("recovers Ethereum addresses and serializes both recovery parities from DER", async () => {
  for (const fixture of fixtureVectors) {
    const signer = fixtureSigner(fixture);
    assert.equal(signer.address, address.toLowerCase());
    assert.equal(await signer.signDigest(fixture.digest), fixture.serialized);
  }
});

test("refuses wrong addresses and malformed or unrepresentable DER signatures", async () => {
  const vector = fixtureVectors[0];
  const mismatched = fixtureSigner({ ...vector, expectedAddress: "0x" + "99".repeat(20) });
  await assert.rejects(mismatched.signDigest(vector.digest), /does not recover to the configured/);
  const trailing = Buffer.concat([Buffer.from(vector.der, "base64"), Buffer.from([0])]).toString("base64");
  await assert.rejects(fixtureSigner({ ...vector, der: trailing }).signDigest(vector.digest), /trailing or truncated DER/);

  // r = 1, s = 2^255, with the necessary positive INTEGER sign octet.
  const invalidS = Buffer.from("302602010102210080" + "00".repeat(31), "hex").toString("base64");
  await assert.rejects(fixtureSigner({ ...vector, der: invalidS }).signDigest(vector.digest), /non-canonical s/);
});
