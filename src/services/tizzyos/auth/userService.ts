import crypto from "crypto";
import mongoose from "mongoose";
import twilio from "twilio";
import { parsePhoneNumberFromString } from "libphonenumber-js";

import {
  APP_ROLES,
  type AppName,
  type AppRole,
} from "../../../models/auth/user.schema";

import { getQutonConnectModels } from "../../../config/tizzygo/qutonConnectDatabase";
import {
  generateAccessToken,
  type UserRole,
} from "../../../config/tizzygo/jwt";
import {
  generateUniqueUsername,
  generateConnectAddress,
} from "../../../config/tizzygo/usernameGenerator";
import {
  bucket,
  deleteFirebaseFile,
  extractPathFromPublicUrl,
} from "../../../config/tizzygo/firebase";

const APP = "TIZZYOS" as const;
const DEFAULT_APP_ROLE = "SELLER" as const;

interface SendOtpInput {
  phone: string;
  deviceName?: string;
  ipAddress?: string;
  userAgent?: string;
}

interface SessionMetadata {
  deviceName?: string;
  ipAddress?: string;
  userAgent?: string;
}

interface SerializedApp {
  app: AppName;
  roles: AppRole[];
}

interface SessionTokens {
  accessToken: string;
  sessionToken: string;
}

interface AddPhoneInput {
  phone: string;
}

interface UpdateProfileInput {
  firstName?: string;
  lastName?: string;
  displayName?: string;
  username?: string;
  connectAddress?: string;
  dateOfBirth?: string | Date;
  gender?: string | null;
  bio?: string;
  recoveryConnect?: string;
  preferences?: {
    theme?: string;
    color?: string | null;
    language?: string;
  };
}

interface ConfirmProfilePhotoInput {
  filePath: string;
}

const OTP_EXPIRY_MS = 4 * 60 * 1000;
const OTP_EXPIRY_SECONDS = 240;
const MAX_OTP_ATTEMPTS = 5;
const MAX_RESENDS = 4;
const RESEND_COOLDOWN_MS = 4 * 60 * 1000;
const SESSION_EXPIRY_MS = 30 * 24 * 60 * 60 * 1000;

const PROFILE_STORAGE_PREFIX = "TizzyOS/Profiles/";

function getAuthModels() {
  return getQutonConnectModels();
}

// ---------------------------------------------------------------------------
// DEVELOPMENT-ONLY OTP BYPASS
// ---------------------------------------------------------------------------

function isBypassFeatureEnabled(): boolean {
  if (process.env.NODE_ENV === "production") {
    return false;
  }

  if (process.env.ENABLE_LOCAL_TEST_OTP_BYPASS !== "true") {
    return false;
  }

  const testUserId = process.env.DEV_TEST_USER_ID;

  if (typeof testUserId !== "string" || !testUserId.trim()) {
    return false;
  }

  return mongoose.Types.ObjectId.isValid(testUserId.trim());
}

function isBypassCandidateUser(user: {
  _id: mongoose.Types.ObjectId;
  status: string;
  apps?: unknown;
}): boolean {
  if (!isBypassFeatureEnabled()) {
    return false;
  }

  const testUserId = (process.env.DEV_TEST_USER_ID as string).trim();

  if (user._id.toString() !== testUserId) {
    return false;
  }

  if (user.status === "suspended" || user.status === "disabled") {
    return false;
  }

  if (user.status !== "active" && user.status !== "pending") {
    return false;
  }

  // TIZZYOS membership must exist with SELLER role for the test user.
  const apps = serializeApps(user.apps);

  const tizzyos = apps.find((entry) => entry.app === APP);

  if (!tizzyos || !tizzyos.roles.includes("SELLER")) {
    return false;
  }

  return true;
}

function checkBypassEligibility(
  user: {
    _id: mongoose.Types.ObjectId;
    status: string;
    phone?: string;
    apps?: unknown;
  } | null,
  normalizedPhone: string,
): { eligible: boolean; reason?: string } {
  if (!isBypassFeatureEnabled()) {
    return { eligible: false };
  }

  if (!user) {
    return { eligible: false };
  }

  if (!isBypassCandidateUser(user)) {
    return { eligible: false };
  }

  if (!user.phone) {
    return {
      eligible: false,
      reason:
        "DEV_TEST_USER_ID is configured but the test account has no phone number assigned. " +
        "Assign a dedicated development phone number to the test account before using the OTP bypass.",
    };
  }

  if (user.phone !== normalizedPhone) {
    return { eligible: false };
  }

  return { eligible: true };
}

// ---------------------------------------------------------------------------
// GENERAL HELPERS
// ---------------------------------------------------------------------------

function hashSessionToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function generateSessionToken(): string {
  return crypto.randomBytes(32).toString("hex");
}

function normalizePhone(phone: string): string {
  if (typeof phone !== "string" || !phone.trim()) {
    throw new Error("Phone number is required");
  }

  const parsed = parsePhoneNumberFromString(phone.trim());

  if (!parsed || !parsed.isValid()) {
    throw new Error(
      "Enter a valid phone number with international country code, e.g. +919876543210",
    );
  }

  return parsed.number;
}

function maskPhone(phone: string): string {
  if (!phone || phone.length < 6) return "******";
  return `${phone.slice(0, 3)}******${phone.slice(-2)}`;
}

function getTwilioClient(): ReturnType<typeof twilio> {
  const sid = process.env.TWILIO_ACCOUNT_SID;
  const token = process.env.TWILIO_AUTH_TOKEN;
  const serviceSid = process.env.TWILIO_VERIFY_SERVICE_SID;

  if (!sid || !token || !serviceSid) {
    throw new Error("Twilio Verify environment variables are not configured");
  }

  return twilio(sid, token);
}

function getVerifyServiceSid(): string {
  const sid = process.env.TWILIO_VERIFY_SERVICE_SID;

  if (!sid) {
    throw new Error("Twilio Verify Service SID is not configured");
  }

  return sid;
}

function getUserRole(role: unknown): UserRole {
  const allowed: readonly UserRole[] = [
    "super_admin",
    "admin",
    "team",
    "business",
    "user",
  ];

  return typeof role === "string" && allowed.includes(role as UserRole)
    ? (role as UserRole)
    : "user";
}

function isValidAppRole(app: AppName, role: string): role is AppRole {
  return (APP_ROLES[app] as readonly string[]).includes(role);
}

function serializeApps(apps: unknown): SerializedApp[] {
  if (!Array.isArray(apps)) return [];

  return (apps as Array<{ app?: unknown; roles?: unknown }>)
    .filter(
      (entry) =>
        typeof entry?.app === "string" &&
        Object.prototype.hasOwnProperty.call(APP_ROLES, entry.app),
    )
    .map((entry) => ({
      app: entry.app as AppName,
      roles: Array.isArray(entry.roles)
        ? (entry.roles.filter(
            (role): role is AppRole =>
              typeof role === "string" &&
              isValidAppRole(entry.app as AppName, role),
          ) as AppRole[])
        : [],
    }));
}

/**
 * Adds TIZZYOS membership without changing any other app membership.
 * Existing TIZZYOS roles are preserved.
 */
function associateWithTizzyOS(apps: unknown): SerializedApp[] {
  const current = serializeApps(apps);
  const existing = current.find((entry) => entry.app === APP);

  if (existing) {
    if (existing.roles.length === 0) {
      existing.roles = [DEFAULT_APP_ROLE];
    }
    return current;
  }

  return [
    ...current,
    {
      app: APP,
      roles: [DEFAULT_APP_ROLE],
    },
  ];
}

function hasTizzyOSAccess(apps: unknown): boolean {
  return serializeApps(apps).some(
    (entry) => entry.app === APP && entry.roles.length > 0,
  );
}

function assertUserCanLogin(user: { status: string }): void {
  if (user.status === "suspended" || user.status === "disabled") {
    throw new Error("Account is suspended or disabled");
  }

  if (user.status !== "active" && user.status !== "pending") {
    throw new Error("Account is not active. Please contact support.");
  }
}

function assertTizzyOSMembership(apps: unknown): void {
  if (!hasTizzyOSAccess(apps)) {
    throw new Error("This account does not have TIZZYOS access");
  }
}

async function createSessionForUser(
  userId: mongoose.Types.ObjectId,
  role: UserRole,
  meta: SessionMetadata,
): Promise<SessionTokens> {
  const { UserSession } = getAuthModels();

  const accessToken = generateAccessToken(userId.toString(), role);
  const sessionToken = generateSessionToken();

  await UserSession.create({
    userId,
    sessionTokenHash: hashSessionToken(sessionToken),
    deviceName: meta.deviceName,
    ipAddress: meta.ipAddress,
    userAgent: meta.userAgent,
    expiresAt: new Date(Date.now() + SESSION_EXPIRY_MS),
    lastUsedAt: new Date(),
  });

  return {
    accessToken,
    sessionToken,
  };
}

async function sendTwilioVerification(phone: string): Promise<void> {
  try {
    await getTwilioClient()
      .verify.v2.services(getVerifyServiceSid())
      .verifications.create({
        to: phone,
        channel: "sms",
      });
  } catch (error: unknown) {
    console.error("[TIZZYOS TWILIO SEND ERROR]", {
      message: error instanceof Error ? error.message : String(error),
      code:
        typeof error === "object" && error !== null && "code" in error
          ? (error as { code?: unknown }).code
          : undefined,
      status:
        typeof error === "object" && error !== null && "status" in error
          ? (error as { status?: unknown }).status
          : undefined,
      phone: maskPhone(phone),
    });

    throw new Error(
      "Could not send OTP. Please try again later or contact support.",
    );
  }
}

async function checkTwilioVerification(
  phone: string,
  code: string,
): Promise<boolean> {
  try {
    const result = await getTwilioClient()
      .verify.v2.services(getVerifyServiceSid())
      .verificationChecks.create({
        to: phone,
        code,
      });

    return result.status === "approved";
  } catch (error: unknown) {
    console.error("[TIZZYOS TWILIO CHECK ERROR]", {
      message: error instanceof Error ? error.message : String(error),
      code:
        typeof error === "object" && error !== null && "code" in error
          ? (error as { code?: unknown }).code
          : undefined,
      phone: maskPhone(phone),
    });

    return false;
  }
}

function serializeUser(user: {
  _id: mongoose.Types.ObjectId;
  firstName: string;
  lastName?: string;
  username: string;
  connectAddress: string;
  displayName?: string;
  profilePhoto?: string;
  phone?: string;
  phoneVerified: boolean;
  status: string;
  connectVerified: boolean;
  role: unknown;
  apps?: unknown;
}) {
  return {
    id: user._id.toString(),
    firstName: user.firstName,
    lastName: user.lastName,
    username: user.username,
    connectAddress: user.connectAddress,
    displayName: user.displayName ?? user.firstName,
    profilePhoto: user.profilePhoto ?? null,
    phone: user.phone,
    phoneVerified: user.phoneVerified,
    status: user.status,
    connectVerified: user.connectVerified,
    role: getUserRole(user.role),
    apps: serializeApps(user.apps),
  };
}

// ---------------------------------------------------------------------------
// STEP 1: SEND PHONE OTP
// ---------------------------------------------------------------------------

export async function sendPhoneOTP(input: SendOtpInput) {
  const { User, VerificationCode } = getAuthModels();

  const phone = normalizePhone(input.phone);

  // This service belongs only to TIZZYOS.
  // Never accept TIZZYGO as the app for a TIZZYOS login.
  const existingUser = await User.findOne({ phone }).lean();

  if (existingUser) {
    assertUserCanLogin(existingUser);
  }

  // --- DEVELOPMENT-ONLY OTP BYPASS ---------------------------------------
  if (isBypassFeatureEnabled()) {
    const eligibility = checkBypassEligibility(
      existingUser as
        | {
            _id: mongoose.Types.ObjectId;
            status: string;
            phone?: string;
            apps?: unknown;
          }
        | null,
      phone,
    );

    if (eligibility.eligible) {
      const verification = await VerificationCode.create({
        destination: phone,
        purpose: "phone_verification",
        expiresAt: new Date(Date.now() + OTP_EXPIRY_MS),
        attempts: 0,
        resendCount: 0,
        signupData: {
          app: APP,
          deviceName: input.deviceName,
          ipAddress: input.ipAddress,
          userAgent: input.userAgent,
          devOtpBypass: true,
        },
      });

      return {
        verificationRequired: true,
        otpBypassed: true,
        verificationId: verification._id.toString(),
        phone: maskPhone(phone),
        expiresInSeconds: OTP_EXPIRY_SECONDS,
        message:
          "Development OTP bypass active for configured test account. Continue to verify step with any 6-digit code.",
      };
    }

    if (eligibility.reason && existingUser) {
      const testUserId = (process.env.DEV_TEST_USER_ID as string).trim();
      if (existingUser._id.toString() === testUserId) {
        throw new Error(eligibility.reason);
      }
    }
  }
  // --- END DEVELOPMENT-ONLY OTP BYPASS -----------------------------------

  // Consume previous unused signup/login OTPs for this phone.
  await VerificationCode.updateMany(
    {
      purpose: "phone_verification",
      destination: phone,
      signupData: { $exists: true },
      verifiedAt: { $exists: false },
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    },
    {
      $set: {
        consumedAt: new Date(),
      },
    },
  );

  const verification = await VerificationCode.create({
    destination: phone,
    purpose: "phone_verification",
    expiresAt: new Date(Date.now() + OTP_EXPIRY_MS),
    attempts: 0,
    resendCount: 0,
    signupData: {
      app: APP,
      deviceName: input.deviceName,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    },
  });

  try {
    await sendTwilioVerification(phone);

    return {
      verificationRequired: true,
      verificationId: verification._id.toString(),
      phone: maskPhone(phone),
      expiresInSeconds: OTP_EXPIRY_SECONDS,
      message: "OTP sent successfully.",
    };
  } catch (error) {
    await VerificationCode.deleteOne({ _id: verification._id });
    throw error;
  }
}

// ---------------------------------------------------------------------------
// STEP 2: VERIFY PHONE OTP AND CREATE A DEVICE SESSION
// ---------------------------------------------------------------------------

export async function verifyPhoneOTP(
  verificationId: string,
  code: string,
) {
  const { User, VerificationCode } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(verificationId)) {
    throw new Error("Invalid or expired verification");
  }

  if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
    throw new Error("Enter the 6-digit OTP");
  }

  const verification = await VerificationCode.findOne({
    _id: verificationId,
    purpose: "phone_verification",
    signupData: { $exists: true },
    verifiedAt: { $exists: false },
    consumedAt: { $exists: false },
    expiresAt: { $gt: new Date() },
  });

  if (!verification || !verification.signupData) {
    throw new Error("Verification expired. Please request a new OTP.");
  }

  if (verification.signupData.app !== APP) {
    throw new Error("This verification does not belong to TIZZYOS");
  }

  if (verification.attempts >= MAX_OTP_ATTEMPTS) {
    throw new Error(
      "Too many verification attempts. Please request a new OTP.",
    );
  }

  // Atomic increment prevents concurrent requests from bypassing the limit.
  const attemptUpdate = await VerificationCode.updateOne(
    {
      _id: verification._id,
      verifiedAt: { $exists: false },
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
      attempts: { $lt: MAX_OTP_ATTEMPTS },
    },
    {
      $inc: { attempts: 1 },
    },
  );

  if (attemptUpdate.modifiedCount !== 1) {
    throw new Error(
      "Too many verification attempts or verification has expired.",
    );
  }

  // --- DEVELOPMENT-ONLY OTP BYPASS ---------------------------------------
  let bypassApproved = false;

  if (isBypassFeatureEnabled()) {
    const bypassUser = await User.findOne({
      phone: verification.destination,
    }).lean();

    const eligibility = checkBypassEligibility(
      bypassUser as
        | {
            _id: mongoose.Types.ObjectId;
            status: string;
            phone?: string;
            apps?: unknown;
          }
        | null,
      verification.destination,
    );

    if (
      eligibility.eligible &&
      (verification.signupData as { devOtpBypass?: boolean }).devOtpBypass ===
        true
    ) {
      bypassApproved = true;
    }
  }
  // --- END DEVELOPMENT-ONLY OTP BYPASS -----------------------------------

  let approved = bypassApproved;

  if (!approved) {
    approved = await checkTwilioVerification(
      verification.destination,
      code,
    );
  }

  if (!approved) {
    throw new Error("Invalid or expired OTP");
  }

  // Claim the OTP exactly once after Twilio approves it.
  const claimedVerification = await VerificationCode.findOneAndUpdate(
    {
      _id: verification._id,
      purpose: "phone_verification",
      verifiedAt: { $exists: false },
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    },
    {
      $set: {
        verifiedAt: new Date(),
        consumedAt: new Date(),
      },
    },
    {
      new: true,
    },
  );

  if (!claimedVerification) {
    throw new Error("This OTP has already been used. Please request a new OTP.");
  }

  const meta: SessionMetadata = {
    deviceName: claimedVerification.signupData?.deviceName,
    ipAddress: claimedVerification.signupData?.ipAddress,
    userAgent: claimedVerification.signupData?.userAgent,
  };

  let user = await User.findOne({
    phone: claimedVerification.destination,
  });

  let isNewUser = false;

  if (user) {
    assertUserCanLogin(user);

    // In bypass mode, do NOT mark phoneVerified=true just to bypass OTP.
    if (!bypassApproved) {
      user.phoneVerified = true;
      user.phoneVerifiedAt = user.phoneVerifiedAt ?? new Date();
    }

    // Preserve TIZZYGO and any other existing app memberships.
    user.apps = associateWithTizzyOS(user.apps);

    await user.save();
  } else {
    // TIZZYOS-specific username prefix.
    const username = await generateUniqueUsername(User, "TIZZYOS");

    user = new User({
      firstName: "TizzyOS",
      displayName: username.toLowerCase(),
      username: username.toLowerCase(),
      connectAddress: generateConnectAddress(username),
      phone: claimedVerification.destination,
      phoneVerified: true,
      phoneVerifiedAt: new Date(),
      role: "user",
      status: "pending",
      connectVerified: false,
      recoveryConnectVerified: false,

      // Do not automatically accept terms.
      termsAccepted: false,

      apps: [
        {
          app: APP,
          roles: [DEFAULT_APP_ROLE],
        },
      ],
    });

    isNewUser = true;

    try {
      await user.save();
    } catch (error: unknown) {
      const isDuplicateKey =
        typeof error === "object" &&
        error !== null &&
        "code" in error &&
        (error as { code?: number }).code === 11000;

      if (!isDuplicateKey) {
        throw error;
      }

      // Another app/device may have created this shared account concurrently.
      user = await User.findOne({
        phone: claimedVerification.destination,
      });

      if (!user) {
        throw new Error("Failed to create account. Please try again.");
      }

      assertUserCanLogin(user);

      user.phoneVerified = true;
      user.phoneVerifiedAt = user.phoneVerifiedAt ?? new Date();
      user.apps = associateWithTizzyOS(user.apps);

      await user.save();

      isNewUser = false;
    }
  }

  // Every successful login creates a new independent device session.
  const tokens = await createSessionForUser(
    user._id,
    getUserRole(user.role),
    meta,
  );

  return {
    message: isNewUser
      ? "TIZZYOS account created successfully."
      : "TIZZYOS login successful.",
    verificationRequired: false,
    isNewUser,
    accessToken: tokens.accessToken,
    sessionToken: tokens.sessionToken,
    user: serializeUser(user),
  };
}

// ---------------------------------------------------------------------------
// RESEND OTP
// ---------------------------------------------------------------------------

export async function resendOTP(verificationId: string) {
  const { User, VerificationCode } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(verificationId)) {
    throw new Error("Invalid verification ID");
  }

  const verification = await VerificationCode.findById(verificationId);

  if (!verification) {
    throw new Error("Invalid or expired verification");
  }

  if (verification.purpose !== "phone_verification") {
    throw new Error("Resend is not supported for this verification type");
  }

  if (verification.signupData?.app !== APP) {
    throw new Error("This verification does not belong to TIZZYOS");
  }

  if (verification.verifiedAt || verification.consumedAt) {
    throw new Error("This verification has already been used");
  }

  if (verification.expiresAt.getTime() <= Date.now()) {
    throw new Error(
      "Verification has expired. Please start the process again.",
    );
  }

  if (
    verification.lastResentAt &&
    Date.now() - verification.lastResentAt.getTime() <
      RESEND_COOLDOWN_MS
  ) {
    const waitSeconds = Math.ceil(
      (RESEND_COOLDOWN_MS -
        (Date.now() - verification.lastResentAt.getTime())) /
        1000,
    );

    throw new Error(
      `Please wait ${waitSeconds} seconds before requesting another OTP`,
    );
  }

  if (verification.resendCount >= MAX_RESENDS) {
    throw new Error(
      "Maximum OTP resend limit reached. Please start the process again.",
    );
  }

  const existingUser = await User.findOne({
    phone: verification.destination,
  }).lean();

  if (existingUser) {
    assertUserCanLogin(existingUser);
  }

  await sendTwilioVerification(verification.destination);

  verification.resendCount += 1;
  verification.lastResentAt = new Date();
  verification.expiresAt = new Date(Date.now() + OTP_EXPIRY_MS);

  await verification.save();

  return {
    verificationRequired: true,
    verificationId: verification._id.toString(),
    phone: maskPhone(verification.destination),
    expiresInSeconds: OTP_EXPIRY_SECONDS,
    message: "A new OTP has been sent to your phone number.",
  };
}

// ---------------------------------------------------------------------------
// CHANGE PHONE NUMBER
// ---------------------------------------------------------------------------

export async function requestAddPhoneOTP(
  userId: string,
  input: AddPhoneInput,
) {
  const { User, VerificationCode } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const phone = normalizePhone(input.phone);
  const user = await User.findById(userId);

  if (!user) throw new Error("User not found");

  assertUserCanLogin(user);
  assertTizzyOSMembership(user.apps);

  const existingPhone = await User.findOne({
    phone,
    _id: { $ne: user._id },
  }).lean();

  if (existingPhone) {
    throw new Error("This phone number is already registered");
  }

  await VerificationCode.updateMany(
    {
      purpose: "phone_verification",
      destination: phone,
      userId: user._id,
      verifiedAt: { $exists: false },
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    },
    {
      $set: {
        consumedAt: new Date(),
      },
    },
  );

  const verification = await VerificationCode.create({
    userId: user._id,
    destination: phone,
    purpose: "phone_verification",
    expiresAt: new Date(Date.now() + OTP_EXPIRY_MS),
    attempts: 0,
    resendCount: 0,
  });

  try {
    await sendTwilioVerification(phone);

    return {
      verificationRequired: true,
      verificationId: verification._id.toString(),
      phone: maskPhone(phone),
      expiresInSeconds: OTP_EXPIRY_SECONDS,
      message: "OTP sent successfully. Verify to update your phone number.",
    };
  } catch (error) {
    await VerificationCode.deleteOne({ _id: verification._id });
    throw error;
  }
}

export async function verifyAddPhoneOTP(
  verificationId: string,
  code: string,
) {
  const { User, VerificationCode } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(verificationId)) {
    throw new Error("Invalid or expired verification");
  }

  if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
    throw new Error("Enter the 6-digit OTP");
  }

  const verification = await VerificationCode.findOne({
    _id: verificationId,
    purpose: "phone_verification",
    signupData: { $exists: false },
    verifiedAt: { $exists: false },
    consumedAt: { $exists: false },
    expiresAt: { $gt: new Date() },
    userId: { $exists: true },
  });

  if (!verification || !verification.userId) {
    throw new Error("Invalid or expired verification");
  }

  const attemptUpdate = await VerificationCode.updateOne(
    {
      _id: verification._id,
      verifiedAt: { $exists: false },
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
      attempts: { $lt: MAX_OTP_ATTEMPTS },
    },
    {
      $inc: { attempts: 1 },
    },
  );

  if (attemptUpdate.modifiedCount !== 1) {
    throw new Error(
      "Too many verification attempts or verification has expired.",
    );
  }

  const approved = await checkTwilioVerification(
    verification.destination,
    code,
  );

  if (!approved) {
    throw new Error("Invalid or expired OTP");
  }

  const claimedVerification = await VerificationCode.findOneAndUpdate(
    {
      _id: verification._id,
      verifiedAt: { $exists: false },
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    },
    {
      $set: {
        verifiedAt: new Date(),
        consumedAt: new Date(),
      },
    },
    {
      new: true,
    },
  );

  if (!claimedVerification) {
    throw new Error("This OTP has already been used");
  }

  const user = await User.findById(claimedVerification.userId);

  if (!user) throw new Error("User not found");

  assertUserCanLogin(user);
  assertTizzyOSMembership(user.apps);

  const existingPhone = await User.findOne({
    phone: claimedVerification.destination,
    _id: { $ne: user._id },
  }).lean();

  if (existingPhone) {
    throw new Error("This phone number is already registered");
  }

  user.phone = claimedVerification.destination;
  user.phoneVerified = true;
  user.phoneVerifiedAt = new Date();

  await user.save();

  return {
    message: "Phone number updated and verified successfully.",
    user: serializeUser(user),
  };
}

// ---------------------------------------------------------------------------
// PROFILE MANAGEMENT
// ---------------------------------------------------------------------------

export async function updateUserProfile(
  userId: string,
  input: UpdateProfileInput,
) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const user = await User.findById(userId);

  if (!user) throw new Error("User not found");

  assertUserCanLogin(user);
  assertTizzyOSMembership(user.apps);

  if (input.firstName !== undefined) {
    if (typeof input.firstName !== "string") {
      throw new Error("First name must be a string");
    }

    const val = input.firstName.trim();

    if (!val) throw new Error("First name cannot be empty");
    if (val.length > 100) throw new Error("First name is too long");

    user.firstName = val;
  }

  if (input.lastName !== undefined) {
    if (typeof input.lastName !== "string") {
      throw new Error("Last name must be a string");
    }

    const val = input.lastName.trim();

    if (val.length > 100) throw new Error("Last name is too long");

    user.lastName = val || undefined;
  }

  if (input.displayName !== undefined) {
    if (typeof input.displayName !== "string") {
      throw new Error("Display name must be a string");
    }

    const val = input.displayName.trim();

    if (val.length > 200) throw new Error("Display name is too long");

    user.displayName = val || undefined;
  }

  if (input.username !== undefined) {
    if (typeof input.username !== "string") {
      throw new Error("Username must be a string");
    }

    const val = input.username.trim().toLowerCase();

    if (!/^[a-z0-9_.]{3,50}$/.test(val)) {
      throw new Error(
        "Username can only contain lowercase letters, numbers, underscore and dot",
      );
    }

    if (val !== user.username) {
      const existing = await User.findOne({
        username: val,
        _id: { $ne: user._id },
      }).lean();

      if (existing) throw new Error("Username is already taken");

      user.username = val;
    }
  }

  if (input.connectAddress !== undefined) {
    if (typeof input.connectAddress !== "string") {
      throw new Error("Connect Address must be a string");
    }

    const val = input.connectAddress.trim().toLowerCase();

    if (!val.endsWith("@quton.com")) {
      throw new Error("Connect Address must end with @quton.com");
    }

    const prefix = val.replace("@quton.com", "");

    if (!/^[a-z0-9_.]{3,50}$/.test(prefix)) {
      throw new Error(
        "Connect Address prefix can only contain lowercase letters, numbers, underscore and dot",
      );
    }

    if (val !== user.connectAddress) {
      const existing = await User.findOne({
        connectAddress: val,
        _id: { $ne: user._id },
      }).lean();

      if (existing) {
        throw new Error("Connect Address is already taken");
      }

      user.connectAddress = val;
    }
  }

  if (input.dateOfBirth !== undefined) {
    const date = new Date(input.dateOfBirth);

    if (Number.isNaN(date.getTime())) {
      throw new Error("Invalid date of birth");
    }

    if (date > new Date()) {
      throw new Error("Date of birth cannot be in the future");
    }

    user.dateOfBirth = date;
  }

  if (input.gender !== undefined) {
    const allowed = [
      "male",
      "female",
      "non_binary",
      "prefer_not_to_say",
      null,
    ];

    if (!allowed.includes(input.gender as string | null)) {
      throw new Error("Invalid gender value");
    }

    user.gender = input.gender as typeof user.gender;
  }

  if (input.bio !== undefined) {
    if (typeof input.bio !== "string") {
      throw new Error("Bio must be a string");
    }

    const val = input.bio.trim();

    if (val.length > 500) throw new Error("Bio is too long");

    user.bio = val;
  }

  if (input.recoveryConnect !== undefined) {
    if (typeof input.recoveryConnect !== "string") {
      throw new Error("Recovery Connect must be a string");
    }

    const val = input.recoveryConnect.trim().toLowerCase();

    if (val && !val.endsWith("@quton.com")) {
      throw new Error("Recovery Connect must end with @quton.com");
    }

    user.recoveryConnect = val || undefined;
  }

  if (input.preferences !== undefined) {
    if (
      typeof input.preferences !== "object" ||
      input.preferences === null ||
      Array.isArray(input.preferences)
    ) {
      throw new Error("Preferences must be an object");
    }

    if (input.preferences.theme !== undefined) {
      const allowed = ["system", "light", "dark"];

      if (!allowed.includes(input.preferences.theme)) {
        throw new Error("Invalid theme value");
      }

      user.preferences.theme =
        input.preferences.theme as typeof user.preferences.theme;
    }

    if (input.preferences.color !== undefined) {
      const val = input.preferences.color;

      if (val !== null && typeof val !== "string") {
        throw new Error("Color must be a string or null");
      }

      if (typeof val === "string" && val.length > 50) {
        throw new Error("Color value is too long");
      }

      user.preferences.color = val ?? undefined;
    }

    if (input.preferences.language !== undefined) {
      if (typeof input.preferences.language !== "string") {
        throw new Error("Language must be a string");
      }

      const val = input.preferences.language.trim().toLowerCase();

      if (val.length > 10) {
        throw new Error("Language value is too long");
      }

      user.preferences.language = val;
    }
  }

  await user.save();

  return {
    message: "Profile updated successfully.",
    user: serializeUser(user),
  };
}

// ---------------------------------------------------------------------------
// PROFILE PHOTO
// ---------------------------------------------------------------------------

export async function confirmProfilePhotoUpload(
  userId: string,
  input: ConfirmProfilePhotoInput,
) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  if (typeof input.filePath !== "string" || !input.filePath.trim()) {
    throw new Error("filePath is required");
  }

  const expectedPrefix = `${PROFILE_STORAGE_PREFIX}${userId}/`;

  if (!input.filePath.startsWith(expectedPrefix)) {
    throw new Error("Profile photo path does not belong to this user");
  }

  const user = await User.findById(userId);

  if (!user) throw new Error("User not found");

  assertUserCanLogin(user);
  assertTizzyOSMembership(user.apps);

  const [exists] = await bucket.file(input.filePath).exists();

  if (!exists) {
    throw new Error("Uploaded file not found. Please upload again.");
  }

  const previousPhoto = user.profilePhoto;

  const publicUrl = `https://storage.googleapis.com/${bucket.name}/${input.filePath}`;

  user.profilePhoto = publicUrl;

  await user.save();

  if (previousPhoto && previousPhoto !== publicUrl) {
    const previousPath = extractPathFromPublicUrl(previousPhoto);

    if (previousPath && previousPath.startsWith(expectedPrefix)) {
      await deleteFirebaseFile(previousPath);
    }
  }

  return {
    message: "Profile photo updated successfully.",
    profilePhoto: publicUrl,
    user: serializeUser(user),
  };
}

export async function deleteUserProfilePhoto(userId: string) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const user = await User.findById(userId);

  if (!user) throw new Error("User not found");

  assertUserCanLogin(user);
  assertTizzyOSMembership(user.apps);

  const currentPhoto = user.profilePhoto;

  user.profilePhoto = undefined;

  await user.save();

  if (currentPhoto) {
    const path = extractPathFromPublicUrl(currentPhoto);

    if (path && path.startsWith(`${PROFILE_STORAGE_PREFIX}${userId}/`)) {
      await deleteFirebaseFile(path);
    }
  }

  return {
    message: "Profile photo removed successfully.",
    user: serializeUser(user),
  };
}

// ---------------------------------------------------------------------------
// REMOVE TIZZYOS FROM SHARED ACCOUNT
// ---------------------------------------------------------------------------

/**
 * Important:
 * This does NOT delete the shared Quton Connect user.
 * It removes only TIZZYOS membership and revokes only TIZZYOS sessions.
 * TIZZYGO and other app memberships remain untouched.
 */
export async function deleteUserAndAssets(userId: string) {
  const { User, UserSession } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const user = await User.findById(userId);

  if (!user) throw new Error("User not found");

  const currentApps = serializeApps(user.apps);

  const hasTizzyOS = currentApps.some((entry) => entry.app === APP);

  if (!hasTizzyOS) {
    throw new Error("This account does not have TIZZYOS membership");
  }

  // Remove only the TIZZYOS membership.
  user.apps = currentApps.filter((entry) => entry.app !== APP);

  await user.save();

  // Revoke only sessions created by TIZZYOS.
  await UserSession.updateMany(
    {
      userId: user._id,
      app: APP,
      revokedAt: { $exists: false },
    },
    {
      $set: {
        revokedAt: new Date(),
      },
    },
  );

  // Do not delete the shared profile photo here.
  // It may also be used by TIZZYGO or another connected app.

  return {
    success: true,
    message: "TIZZYOS membership removed successfully.",
    userId: user._id.toString(),
    remainingApps: serializeApps(user.apps),
  };
}

// ---------------------------------------------------------------------------
// APP ROLE MANAGEMENT
// ---------------------------------------------------------------------------

export async function setUserAppRoles(
  userId: string,
  app: AppName,
  roles: AppRole[],
) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  if (app !== APP) {
    throw new Error("This service can only update TIZZYOS roles");
  }

  if (!Array.isArray(roles)) {
    throw new Error("App roles must be an array");
  }

  const uniqueRoles = [...new Set(roles)];

  if (uniqueRoles.length !== roles.length) {
    throw new Error("Duplicate app roles are not allowed");
  }

  for (const role of uniqueRoles) {
    if (!isValidAppRole(APP, role)) {
      throw new Error(`Role "${role}" is not valid for TIZZYOS`);
    }
  }

  const user = await User.findById(userId);

  if (!user) throw new Error("User not found");

  const currentApps = serializeApps(user.apps);
  const existingIndex = currentApps.findIndex(
    (entry) => entry.app === APP,
  );

  const updatedEntry: SerializedApp = {
    app: APP,
    roles: uniqueRoles,
  };

  if (existingIndex >= 0) {
    currentApps[existingIndex] = updatedEntry;
  } else {
    currentApps.push(updatedEntry);
  }

  user.apps = currentApps;

  await user.save();

  return {
    userId: user._id.toString(),
    apps: serializeApps(user.apps),
  };
}

export async function removeUserApp(
  userId: string,
  app: AppName,
) {
  if (app !== APP) {
    throw new Error("This service can only remove TIZZYOS membership");
  }

  return deleteUserAndAssets(userId);
}

// ---------------------------------------------------------------------------
// LOGOUT — REVOKE ONLY THE CURRENT DEVICE SESSION
// ---------------------------------------------------------------------------

export async function logoutUser(
  userId: string,
  sessionTokenHash: string,
) {
  const { UserSession } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const session = await UserSession.findOneAndUpdate(
    {
      userId,
      app: APP,
      sessionTokenHash,
      $or: [
        { revokedAt: { $exists: false } },
        { revokedAt: null },
      ],
    },
    {
      $set: {
        revokedAt: new Date(),
      },
    },
    {
      new: true,
    },
  );

  if (!session) {
    throw new Error("TIZZYOS session not found or already logged out");
  }

  return {
    success: true,
    message: "Logged out from this device successfully.",
  };
}

// ---------------------------------------------------------------------------
// GET CURRENT USER
// ---------------------------------------------------------------------------

export async function getCurrentUser(userId: string) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const user = await User.findById(userId)
    .select(
      [
        "firstName",
        "lastName",
        "username",
        "connectAddress",
        "displayName",
        "profilePhoto",
        "dateOfBirth",
        "gender",
        "bio",
        "role",
        "status",
        "connectVerified",
        "connectVerifiedAt",
        "phone",
        "phoneVerified",
        "phoneVerifiedAt",
        "recoveryConnect",
        "recoveryConnectVerified",
        "recoveryConnectVerifiedAt",
        "preferences",
        "termsAccepted",
        "termsAcceptedAt",
        "apps",
        "createdAt",
        "updatedAt",
      ].join(" "),
    )
    .lean();

  if (!user) throw new Error("User not found");

  assertUserCanLogin(user);
  assertTizzyOSMembership(user.apps);

  return {
    id: user._id.toString(),
    firstName: user.firstName,
    lastName: user.lastName,
    username: user.username,
    connectAddress: user.connectAddress,
    displayName: user.displayName ?? user.firstName,
    profilePhoto: user.profilePhoto ?? null,
    dateOfBirth: user.dateOfBirth,
    gender: user.gender,
    bio: user.bio,
    role: getUserRole(user.role),
    status: user.status,
    connectVerified: user.connectVerified,
    connectVerifiedAt: user.connectVerifiedAt,
    phone: user.phone,
    phoneVerified: user.phoneVerified,
    phoneVerifiedAt: user.phoneVerifiedAt,
    recoveryConnect: user.recoveryConnect,
    recoveryConnectVerified: user.recoveryConnectVerified,
    recoveryConnectVerifiedAt: user.recoveryConnectVerifiedAt,
    preferences: user.preferences,
    termsAccepted: user.termsAccepted,
    termsAcceptedAt: user.termsAcceptedAt,
    apps: serializeApps(user.apps),
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

// ---------------------------------------------------------------------------
// REFRESH ACCESS TOKEN — TIZZYOS SESSION ONLY
// ---------------------------------------------------------------------------

export async function refreshAccessToken(sessionToken: string) {
  const { User, UserSession } = getAuthModels();

  if (typeof sessionToken !== "string" || !sessionToken.trim()) {
    throw new Error("Session token is required");
  }

  const session = await UserSession.findOne({
    app: APP,
    sessionTokenHash: hashSessionToken(sessionToken),
    $or: [
      { revokedAt: { $exists: false } },
      { revokedAt: null },
    ],
    expiresAt: { $gt: new Date() },
  });

  if (!session) {
    throw new Error("TIZZYOS session expired or invalid");
  }

  const user = await User.findById(session.userId);

  if (!user) {
    throw new Error("User not found");
  }

  if (
    user.status === "suspended" ||
    user.status === "disabled" ||
    !user.phoneVerified
  ) {
    throw new Error(
      "Account is suspended, disabled, or phone is unverified",
    );
  }

  // Prevent a TIZZYOS session from working after TIZZYOS membership is removed.
  assertTizzyOSMembership(user.apps);

  const accessToken = generateAccessToken(
    user._id.toString(),
    getUserRole(user.role),
  );

  session.lastUsedAt = new Date();

  await session.save();

  return {
    accessToken,
  };
}