
import "dotenv/config";

import mongoose from "mongoose";

import {
  connectQutonConnectDB,
  getQutonConnectModels,
} from "../../src/config/tizzygo/qutonConnectDatabase";

const TEST_USERNAME = "devtest.tizzyos";
const TEST_CONNECT_ADDRESS = `${TEST_USERNAME}@quton.com`;
const TEST_PHONE = "+919983141558";

// Expected development test account ID.
const EXPECTED_TEST_USER_ID = "6b2e5099042d31abd2fb87b4";

async function main() {
  if (process.env.NODE_ENV !== "development") {
    throw new Error(
      "Test user setup is allowed only in development.",
    );
  }

  if (
    process.env.DEV_TEST_DB_CONFIRMATION !==
    "I_AM_USING_DEV_DATABASE"
  ) {
    throw new Error(
      "Confirm that you are using a development database.",
    );
  }

  await connectQutonConnectDB();

  const { User } = getQutonConnectModels();

  let user = await User.findOne({
    username: TEST_USERNAME,
  });

  if (user) {
    if (user._id.toString() !== EXPECTED_TEST_USER_ID) {
      throw new Error(
        "User ID mismatch. Refusing to modify this account.",
      );
    }

    console.log("Existing development test user found.");
  } else {
    const existingId = await User.findById(
      EXPECTED_TEST_USER_ID,
    );

    if (existingId) {
      throw new Error(
        "Expected test user ID already belongs to another account.",
      );
    }

    user = new User({
      firstName: "Development Tester",
      username: TEST_USERNAME,
      connectAddress: TEST_CONNECT_ADDRESS,
      displayName: "TizzyOS Test User",
      role: "user",
      status: "active",
      apps: [],
      preferences: {
        theme: "system",
        language: "en",
      },
      termsAccepted: false,
    });

    user._id = new mongoose.Types.ObjectId(
      EXPECTED_TEST_USER_ID,
    );
  }

  // Prevent duplicate phone numbers.
  const phoneOwner = await User.findOne({
    phone: TEST_PHONE,
    _id: { $ne: user._id },
  });

  if (phoneOwner) {
    throw new Error(
      "Test phone number is already assigned to another account.",
    );
  }

  // Preserve existing app memberships and add/update both apps.
  const apps = user.apps ?? [];

  const appMemberships = [
    { app: "TIZZYGO", roles: ["USER"] },
    { app: "TIZZYOS", roles: ["SELLER"] },
  ];

  for (const membership of appMemberships) {
    const existingApp = apps.find(
      (item: any) => item.app === membership.app,
    );

    if (existingApp) {
      existingApp.roles = membership.roles;
    } else {
      apps.push(membership);
    }
  }

  user.apps = apps;

  // Development-only simulated phone verification.
  user.phone = TEST_PHONE;
  user.phoneVerified = true;
  user.phoneVerifiedAt = new Date();
  user.status = "active";

  await user.save();

  console.log("\n========== DEVELOPMENT TEST USER READY ==========\n");

  console.log("User ID:", user._id.toString());
  console.log("Username:", user.username);
  console.log("Connect Address:", user.connectAddress);
  console.log("Phone:", user.phone);
  console.log("Phone Verified:", user.phoneVerified);
  console.log("Phone Verified At:", user.phoneVerifiedAt);
  console.log("Global Role:", user.role);
  console.log("Status:", user.status);

  console.log("\nApp Memberships:");
  console.log("TIZZYGO: USER");
  console.log("TIZZYOS: SELLER");

  console.log("\nNo session or auth token was generated.");

  console.log("\n=================================================\n");
}

main()
  .catch((error) => {
    console.error("Development test user setup failed:", error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await mongoose.disconnect();
  });
