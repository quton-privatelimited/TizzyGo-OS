// reset-tester-password.js — backend root me rakh ke chalao
// node reset-tester-password.js

// FIX: .env load karo — warna QUTON_CONNECT_MONGO_URI undefined rahega
require("dotenv").config({ path: require("path").join(__dirname, ".env") });

const bcrypt = require("bcrypt");
const { MongoClient, ObjectId } = require("mongodb");

async function main() {
  // Tumhare backend me env ka naam QUTON_CONNECT_MONGO_URI hai
  // Sab possible naam check karo taaki koi ek toh mil jaye
  const uri =
    process.env.QUTON_CONNECT_MONGO_URI

  if (!uri) {
    console.log("❌ .env me MONGO URI nahi mila!");
    console.log("Check karo .env me ye naam kya hai:");
    console.log(Object.keys(process.env).filter((k) => k.includes("MONGO")));
    process.exit(1);
  }

  console.log("✅ URI mil gaya:", uri.replace(/\/\/.*@/, "//***@")); // password chhupake dikhayega

  const NEW_PASSWORD = "12345678";
  const TESTER_ID = "6ae6d1e7d2e6670c0d1746b3";

  const client = new MongoClient(uri);
  await client.connect();
  const db = client.db();
  console.log("✅ DB connected:", db.databaseName);

  const creds = db.collection("usercredentials");

  // 1. Pehle dekho abhi kya pada hai
  const before = await creds.findOne({ userId: new ObjectId(TESTER_ID) });
  console.log("BEFORE:", {
    found: !!before,
    hashPrefix: before?.passwordHash?.substring(0, 7),
    hashLength: before?.passwordHash?.length,
    failedAttempts: before?.failedLoginAttempts,
    lockedUntil: before?.lockedUntil,
  });

  if (!before) {
    console.log("❌ usercredentials me tester ka record hi nahi hai!");
    await client.close();
    return;
  }

  // 2. Naya hash banao
  const newHash = await bcrypt.hash(NEW_PASSWORD, 10);
  console.log("NEW HASH:", newHash);

  // 3. Verify karo
  const selfCheck = await bcrypt.compare(NEW_PASSWORD, newHash);
  console.log("SELF CHECK (true hona chahiye):", selfCheck);

  // 4. DB me update karo + lock clear karo
  const result = await creds.updateOne(
    { userId: new ObjectId(TESTER_ID) },
    {
      $set: {
        passwordHash: newHash,
        passwordChangedAt: new Date(),
        failedLoginAttempts: 0,
        lockedUntil: null,
        updatedAt: new Date(),
      },
    }
  );
  console.log("UPDATED:", result.modifiedCount);

  // 5. Dobara DB se padh ke verify karo
  const after = await creds.findOne({ userId: new ObjectId(TESTER_ID) });
  const finalCheck = await bcrypt.compare(NEW_PASSWORD, after.passwordHash);
  console.log("FINAL CHECK DB SE (true hona chahiye):", finalCheck);

  await client.close();
  console.log("Done bhai ✅ — ab Tester.1 / 12345678 se login karo");
}

main().catch((e) => {
  console.error("❌ ERROR:", e);
  process.exit(1);
});