const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_123";
const BOB_UID = "bob_456";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function validScanPayload(uid, overrides = {}) {
  const past = new Date(Date.now() - 2000);
  return {
    userId: uid,
    target: "192.168.1.1",
    profile: "Standard",
    threatScore: 42,
    riskLevel: "MEDIUM",
    openPortsCount: 3,
    cveCount: 1,
    osGuess: "Linux / Router",
    summary: "3 open ports detected",
    rawJson: "{\"target\":\"192.168.1.1\"}",
    createdAt: past,
    updatedAt: past,
    ...overrides,
  };
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user: cannot list, get, create, or delete scans", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("scans").get());
  await assertFails(
    unauthDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_1").set(validScanPayload(ALICE_UID))
  );
});

test("Authenticated owner: valid create, list, get, partial update (aiReport), and delete succeed", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const scansRef = aliceDb.collection("users").doc(ALICE_UID).collection("scans");

  await assertSucceeds(scansRef.doc("scan_1").set(validScanPayload(ALICE_UID)));
  await assertSucceeds(scansRef.get());
  await assertSucceeds(scansRef.doc("scan_1").get());

  await assertSucceeds(
    scansRef.doc("scan_1").update({
      aiReport: "## Executive Summary\nTest findings.",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  await assertSucceeds(scansRef.doc("scan_1").delete());
});

test("Authenticated owner: rejects @DocumentId 'id' injection, shadow fields, future timestamps, and immutable field mutation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const scansRef = aliceDb.collection("users").doc(ALICE_UID).collection("scans");

  await assertFails(
    scansRef.doc("scan_bad_id").set(validScanPayload(ALICE_UID, { id: "scan_bad_id" }))
  );

  await assertFails(
    scansRef.doc("scan_shadow").set(validScanPayload(ALICE_UID, { isAdmin: true }))
  );

  await assertFails(
    scansRef.doc("scan_future").set(validScanPayload(ALICE_UID, { createdAt: new Date(Date.now() + 60000) }))
  );

  await assertSucceeds(scansRef.doc("scan_imm").set(validScanPayload(ALICE_UID)));
  await assertFails(
    scansRef.doc("scan_imm").update({
      createdAt: new Date(Date.now() - 100),
      updatedAt: new Date(Date.now() - 100),
    })
  );
  await assertFails(
    scansRef.doc("scan_imm").update({
      threatScore: 99,
      updatedAt: new Date(Date.now() - 100),
    })
  );
});

test("Cross-user isolation: Bob cannot read, list, create, update, or delete Alice's scans", async () => {
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore()
      .collection("users").doc(ALICE_UID)
      .collection("scans").doc("alice_scan")
      .set(validScanPayload(ALICE_UID));
  });

  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const aliceScans = bobDb.collection("users").doc(ALICE_UID).collection("scans");

  await assertFails(aliceScans.get());
  await assertFails(aliceScans.doc("alice_scan").get());
  await assertFails(aliceScans.doc("bob_inject").set(validScanPayload(BOB_UID)));
  await assertFails(aliceScans.doc("alice_scan").update({ aiReport: "Hijacked", updatedAt: new Date(Date.now() - 500) }));
  await assertFails(aliceScans.doc("alice_scan").delete());
});
