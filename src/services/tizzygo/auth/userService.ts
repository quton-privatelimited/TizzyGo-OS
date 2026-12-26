import crypto from "crypto";
import mongoose from "mongoose";
import twilio from "twilio";
import { parsePhoneNumberFromString } from "libphonenumber-js";

import { type AppName, type AppRole } from "../../../models/auth/user.schema";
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

// This service manages only TIZZYGO membership.
// The underlying User record is shared with TIZZYOS.
const APP = "TIZZYGO" as const;
const APP_ROLE: AppRole = "USER";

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
const RESEND_COOLDOWN_MS = 60 * 1000;
const SESSION_EXPIRY_MS = 30 * 24 * 60 * 60 * 1000;

const PROFILE_PHOTO_PREFIX = "TizzyGo-OS/Profiles";

function getAuthModels() {
  return getQutonConnectModels();
}

// ---------------------------------------------------------------------------
// DEVELOPMENT-ONLY OTP BYPASS
// ---------------------------------------------------------------------------

/**
 * Returns true only when ALL of the following hold:
 *  - NODE_ENV !== "production"
 *  - ENABLE_LOCAL_TEST_OTP_BYPASS === "true"
 *  - DEV_TEST_USER_ID is a valid non-empty string
 *
 * Does NOT check the user yet. Use isBypassCandidateUser for that.
 */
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

/**
 * Checks whether the given user is the configured DEV_TEST_USER_ID AND
 * has valid TIZZYGO membership with the USER role, and is allowed to login.
 *
 * Does NOT check the phone number. Phone matching is done by the caller.
 */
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

  // TIZZYGO membership must exist with USER role.
  const apps = serializeApps(user.apps);

  const tizzygo = apps.find((entry) => entry.app === APP);

  if (!tizzygo || !tizzygo.roles.includes(APP_ROLE)) {
    return false;
  }

  return true;
}

/**
 * Full bypass eligibility check including the phone number.
 *
 * Returns { eligible: true } only when:
 *  - Bypass feature is enabled
 *  - User exists and _id === DEV_TEST_USER_ID
 *  - User has a phone assigned
 *  - Normalized incoming phone === user.phone
 *  - User is login-eligible and has TIZZYGO USER membership
 *
 * Otherwise returns { eligible: false, reason } so the caller can:
 *  - fall back to normal OTP for non-test users, OR
 *  - surface a clear configuration error for the test user.
 */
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
    // Incoming phone is not the test user's phone -> not eligible.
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

function serializeApps(apps: unknown): SerializedApp[] {
  if (!Array.isArray(apps)) return [];

  return (apps as Array<{ app?: unknown; roles?: unknown }>)
    .filter(
      (entry) =>
        typeof entry.app === "string" &&
        ["TIZZYGO", "TIZZYOS", "LINKEDROP"].includes(entry.app),
    )
    .map((entry) => ({
      app: entry.app as AppName,
      roles: Array.isArray(entry.roles)
        ? ([...entry.roles] as AppRole[])
        : [],
    }));
}

/**
 * Adds TIZZYGO membership without changing other app memberships.
 */
function associateWithTizzygo(apps: unknown): SerializedApp[] {
  const current = serializeApps(apps);
  const existing = current.find((entry) => entry.app === APP);

  if (!existing) {
    current.push({
      app: APP,
      roles: [APP_ROLE],
    });

    return current;
  }

  // TIZZYGO supports only USER.
  // Do not modify memberships belonging to other apps.
  existing.roles = [APP_ROLE];

  return current;
}

function assertUserCanLogin(user: { status: string }): void {
  if (user.status === "suspended" || user.status === "disabled") {
    throw new Error("Account is suspended or disabled");
  }

  if (user.status !== "active" && user.status !== "pending") {
    throw new Error("Account is not active. Please contact support.");
  }
}

function isDuplicateKeyError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: number }).code === 11000
  );
}

function getProfilePhotoPrefix(userId: string): string {
  return `${PROFILE_PHOTO_PREFIX}/${userId}/`;
}

function createRandomProfileName(prefix: string): string {
  return `${prefix}${crypto.randomBytes(4).toString("hex")}`;
}

// ---------------------------------------------------------------------------
// SESSION MANAGEMENT
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// TWILIO OTP
// ---------------------------------------------------------------------------

async function sendTwilioVerification(phone: string): Promise<void> {
  try {
    await getTwilioClient()
      .verify.v2.services(getVerifyServiceSid())
      .verifications.create({
        to: phone,
        channel: "sms",
      });
  } catch (error: unknown) {
    console.error("[TWILIO VERIFY SEND ERROR]", {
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
    console.error("[TWILIO VERIFY CHECK ERROR]", {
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

// ---------------------------------------------------------------------------
// USER SERIALIZATION
// ---------------------------------------------------------------------------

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
// PHONE OTP — STEP 1: SEND OTP
// Signup and login use the same flow.
// ---------------------------------------------------------------------------

export async function sendPhoneOtp(input: SendOtpInput) {
  const { User, VerificationCode } = getAuthModels();

  const phone = normalizePhone(input.phone);

  // Same phone always resolves to the same shared account.
  const existingUser = await User.findOne({ phone }).lean();
console.log("[DEV OTP BYPASS DEBUG]", {
  nodeEnv: process.env.NODE_ENV,
  featureEnabled:
    process.env.ENABLE_LOCAL_TEST_OTP_BYPASS === "true",
  configuredUserId: process.env.DEV_TEST_USER_ID,
  incomingPhone: phone,
  userFound: Boolean(existingUser),
  foundUserId: existingUser?._id?.toString(),
  storedPhone: existingUser?.phone,
  userStatus: existingUser?.status,
  apps: existingUser?.apps,
  bypassCandidate: existingUser
    ? isBypassCandidateUser(existingUser as any)
    : false,
});
  if (existingUser) {
    assertUserCanLogin(existingUser);
  }

  // --- DEVELOPMENT-ONLY OTP BYPASS ---------------------------------------
  // Only applies when the incoming phone belongs to the exact configured
  // DEV_TEST_USER_ID account. Production always falls through.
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
      // Still create a VerificationCode so the existing two-step flow and
      // verificationId contract are preserved. Twilio is NOT called.
      const verification = await VerificationCode.create({
        destination: phone,
        purpose: "phone_verification",
        expiresAt: new Date(Date.now() + OTP_EXPIRY_MS),
        attempts: 0,
        resendCount: 0,
        lastResentAt: new Date(),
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
        resendAfterSeconds: RESEND_COOLDOWN_MS / 1000,
        message:
          "Development OTP bypass active for configured test account. Continue to verify step with any 6-digit code.",
      };
    }

    // If the configured test user is the one found but eligibility failed
    // for a config reason (no phone assigned), surface a clear error instead
    // of silently sending a real OTP. This prevents confusion.
    if (eligibility.reason && existingUser) {
      const testUserId = (process.env.DEV_TEST_USER_ID as string).trim();
      if (existingUser._id.toString() === testUserId) {
        throw new Error(eligibility.reason);
      }
    }
  }
  // --- END DEVELOPMENT-ONLY OTP BYPASS -----------------------------------

  // Invalidate previous pending signup/login OTPs for this phone.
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
    lastResentAt: new Date(),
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
      resendAfterSeconds: RESEND_COOLDOWN_MS / 1000,
      message: "OTP sent successfully.",
    };
  } catch (error) {
    await VerificationCode.deleteOne({
      _id: verification._id,
    });

    throw error;
  }
}

// ---------------------------------------------------------------------------
// PHONE OTP — STEP 2: VERIFY OTP
// Existing account = login.
// New phone number = create one shared account.
// ---------------------------------------------------------------------------

export async function verifyPhoneOtp(
  verificationId: string,
  code: string,
) {
  const { User, UserSession, VerificationCode } = getAuthModels();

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

  if (verification.attempts >= MAX_OTP_ATTEMPTS) {
    throw new Error(
      "Too many verification attempts. Please request a new OTP.",
    );
  }

  // Increment attempts before contacting Twilio.
  verification.attempts += 1;
  await verification.save();

  // --- DEVELOPMENT-ONLY OTP BYPASS ---------------------------------------
  // Re-check all conditions independently. Never trust the frontend.
  // Only skip Twilio when the verification was created for the bypass AND
  // the user still resolves to DEV_TEST_USER_ID with valid membership.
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

    // Also require that this verification record was created in bypass mode
    // (so a real OTP record for some other user cannot be hijacked).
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

  // Atomically claim this verification.
  // This prevents the same verification ID from creating multiple sessions
  // through concurrent requests.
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
    deviceName: verification.signupData.deviceName,
    ipAddress: verification.signupData.ipAddress,
    userAgent: verification.signupData.userAgent,
  };

  const phone = verification.destination;

  let user = await User.findOne({ phone });
  let isNewUser = false;

  if (user) {
    // Existing account: preserve all profile and other app data.
    assertUserCanLogin(user);

    // In bypass mode, do NOT mark phoneVerified=true just to bypass OTP.
    // Only the normal Twilio-approved path sets phoneVerified.
    if (!bypassApproved) {
      user.phoneVerified = true;
      user.phoneVerifiedAt = user.phoneVerifiedAt ?? new Date();
    }

    // Add TIZZYGO membership without deleting TIZZYOS/LINKEDROP.
    user.apps = associateWithTizzygo(user.apps);

    await user.save();
  } else {
    // Generate a username with the TIZZYGO prefix.
    const username = await generateUniqueUsername(User, APP);

    user = new User({
      firstName: createRandomProfileName("User"),
      lastName: createRandomProfileName("Member"),
      displayName: username.toLowerCase(),
      username: username.toLowerCase(),
      connectAddress: generateConnectAddress(username),

      phone,
      phoneVerified: true,
      phoneVerifiedAt: new Date(),

      role: "user",
      status: "pending",

      connectVerified: false,
      recoveryConnectVerified: false,

      // Terms must be accepted explicitly through the appropriate flow.
      termsAccepted: false,

      apps: [
        {
          app: APP,
          roles: [APP_ROLE],
        },
      ],
    });

    try {
      await user.save();
      isNewUser = true;
    } catch (error: unknown) {
      if (!isDuplicateKeyError(error)) {
        throw error;
      }

      // Another request may have created this phone account at the same time.
      // Recover only when the phone account actually exists.
      const existingUser = await User.findOne({ phone });

      if (!existingUser) {
        throw new Error(
          "Account creation conflicted with another record. Please try again.",
        );
      }

      assertUserCanLogin(existingUser);

      existingUser.phoneVerified = true;
      existingUser.phoneVerifiedAt =
        existingUser.phoneVerifiedAt ?? new Date();

      existingUser.apps = associateWithTizzygo(existingUser.apps);

      await existingUser.save();

      user = existingUser;
      isNewUser = false;
    }
  }

  // Each device gets its own independent session.
  // Do not delete the shared user if session creation fails.
  const tokens = await createSessionForUser(
    user._id,
    getUserRole(user.role),
    meta,
  );

  return {
    message: isNewUser
      ? "Account created successfully."
      : "Login successful.",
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

  if (!verification.signupData && !verification.userId) {
    throw new Error("Invalid verification");
  }

  if (verification.userId && !verification.signupData) {
    const user = await User.findById(verification.userId);

    if (!user) {
      throw new Error("Associated account not found");
    }

    assertUserCanLogin(user);
  }

  try {
    await sendTwilioVerification(verification.destination);
  } catch {
    throw new Error(
      "Could not resend OTP. Please try again later or contact support.",
    );
  }

  verification.attempts = 0;
  verification.resendCount += 1;
  verification.lastResentAt = new Date();
  verification.expiresAt = new Date(Date.now() + OTP_EXPIRY_MS);

  await verification.save();

  return {
    verificationRequired: true,
    verificationId: verification._id.toString(),
    phone: maskPhone(verification.destination),
    expiresInSeconds: OTP_EXPIRY_SECONDS,
    resendAfterSeconds: RESEND_COOLDOWN_MS / 1000,
    message: "A new OTP has been sent to your phone number.",
  };
}

// ---------------------------------------------------------------------------
// PHONE NUMBER CHANGE — REQUEST OTP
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

  if (!user) {
    throw new Error("User not found");
  }

  assertUserCanLogin(user);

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
    lastResentAt: new Date(),
  });

  try {
    await sendTwilioVerification(phone);

    return {
      verificationRequired: true,
      verificationId: verification._id.toString(),
      phone: maskPhone(phone),
      expiresInSeconds: OTP_EXPIRY_SECONDS,
      resendAfterSeconds: RESEND_COOLDOWN_MS / 1000,
      message: "OTP sent successfully. Verify to update your phone number.",
    };
  } catch (error) {
    await VerificationCode.deleteOne({
      _id: verification._id,
    });

    throw error;
  }
}

// ---------------------------------------------------------------------------
// PHONE NUMBER CHANGE — VERIFY OTP
// ---------------------------------------------------------------------------

export async function verifyAddPhoneOTP(
  userId: string,
  verificationId: string,
  code: string,
) {
  const { User, VerificationCode } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  if (!mongoose.Types.ObjectId.isValid(verificationId)) {
    throw new Error("Invalid or expired verification");
  }

  if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
    throw new Error("Enter the 6-digit OTP");
  }

  const verification = await VerificationCode.findOne({
    _id: verificationId,
    userId,
    purpose: "phone_verification",
    signupData: { $exists: false },
    verifiedAt: { $exists: false },
    consumedAt: { $exists: false },
    expiresAt: { $gt: new Date() },
  });

  if (!verification) {
    throw new Error("Invalid or expired verification");
  }

  if (verification.attempts >= MAX_OTP_ATTEMPTS) {
    throw new Error(
      "Too many verification attempts. Please request a new OTP.",
    );
  }

  verification.attempts += 1;
  await verification.save();

  const approved = await checkTwilioVerification(
    verification.destination,
    code,
  );

  if (!approved) {
    throw new Error("Invalid or expired OTP");
  }

  // Claim the verification so it cannot be reused concurrently.
  const claimedVerification = await VerificationCode.findOneAndUpdate(
    {
      _id: verification._id,
      userId,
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

  const user = await User.findById(userId);

  if (!user) {
    throw new Error("User not found");
  }

  assertUserCanLogin(user);

  const existingPhone = await User.findOne({
    phone: verification.destination,
    _id: { $ne: user._id },
  }).lean();

  if (existingPhone) {
    throw new Error("This phone number is already registered");
  }

  user.phone = verification.destination;
  user.phoneVerified = true;
  user.phoneVerifiedAt = new Date();

  try {
    await user.save();
  } catch (error: unknown) {
    if (isDuplicateKeyError(error)) {
      throw new Error("This phone number is already registered");
    }

    throw error;
  }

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

  if (!user) {
    throw new Error("User not found");
  }

  assertUserCanLogin(user);

  if (input.firstName !== undefined) {
    const val = input.firstName.trim();

    if (!val) {
      throw new Error("First name cannot be empty");
    }

    if (val.length > 100) {
      throw new Error("First name is too long");
    }

    user.firstName = val;
  }

  if (input.lastName !== undefined) {
    const val = input.lastName.trim();

    if (val.length > 100) {
      throw new Error("Last name is too long");
    }

    user.lastName = val || undefined;
  }

  if (input.displayName !== undefined) {
    const val = input.displayName.trim();

    if (val.length > 200) {
      throw new Error("Display name is too long");
    }

    user.displayName = val || undefined;
  }

  if (input.username !== undefined) {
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

      if (existing) {
        throw new Error("Username is already taken");
      }

      user.username = val;
    }
  }

  if (input.connectAddress !== undefined) {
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
    const val = input.bio.trim();

    if (val.length > 500) {
      throw new Error("Bio is too long");
    }

    user.bio = val;
  }

  if (input.recoveryConnect !== undefined) {
    const val = input.recoveryConnect.trim().toLowerCase();

    if (val && !val.endsWith("@quton.com")) {
      throw new Error("Recovery Connect must end with @quton.com");
    }

    user.recoveryConnect = val || undefined;
  }

  if (input.preferences !== undefined) {
    if (!user.preferences) {
      user.preferences = {} as typeof user.preferences;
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

      if (
        val !== null &&
        typeof val === "string" &&
        val.length > 50
      ) {
        throw new Error("Color value is too long");
      }

      user.preferences.color = val ?? undefined;
    }

    if (input.preferences.language !== undefined) {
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

  const expectedPrefix = getProfilePhotoPrefix(userId);

  if (!input.filePath.startsWith(expectedPrefix)) {
    throw new Error("Profile photo path does not belong to this user");
  }

  const user = await User.findById(userId);

  if (!user) {
    throw new Error("User not found");
  }

  assertUserCanLogin(user);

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

  if (!user) {
    throw new Error("User not found");
  }

  assertUserCanLogin(user);

  const currentPhoto = user.profilePhoto;

  user.profilePhoto = undefined;

  await user.save();

  if (currentPhoto) {
    const path = extractPathFromPublicUrl(currentPhoto);
    const expectedPrefix = getProfilePhotoPrefix(userId);

    if (path && path.startsWith(expectedPrefix)) {
      await deleteFirebaseFile(path);
    }
  }

  return {
    message: "Profile photo removed successfully.",
    user: serializeUser(user),
  };
}

// ---------------------------------------------------------------------------
// REMOVE TIZZYGO MEMBERSHIP / DELETE ACCOUNT
// ---------------------------------------------------------------------------

/**
 * Removes TIZZYGO from the shared account.
 *
 * If TIZZYOS or another app is still connected, the shared User record
 * and its profile are preserved.
 *
 * The entire user is deleted only when no app memberships remain.
 */
export async function deleteUserAndAssets(userId: string) {
  const { User, UserSession } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const user = await User.findById(userId);

  if (!user) {
    throw new Error("User not found");
  }

  const remainingApps = serializeApps(user.apps).filter(
    (entry) => entry.app !== APP,
  );

  if (remainingApps.length > 0) {
    // Preserve the shared account and other app memberships.
    user.apps = remainingApps;
    await user.save();

    return {
      success: true,
      accountDeleted: false,
      message:
        "TIZZYGO has been removed. Your other app accounts remain active.",
      apps: serializeApps(user.apps),
    };
  }

  // No app memberships remain: delete the shared account.
  const photo = user.profilePhoto;

  await Promise.all([
    UserSession.deleteMany({
      userId: user._id,
    }),
    User.deleteOne({
      _id: user._id,
    }),
  ]);

  if (photo) {
    const path = extractPathFromPublicUrl(photo);
    const expectedPrefix = getProfilePhotoPrefix(userId);

    if (path && path.startsWith(expectedPrefix)) {
      await deleteFirebaseFile(path);
    }
  }

  return {
    success: true,
    accountDeleted: true,
    message: "User and associated assets deleted successfully.",
  };
}

// ---------------------------------------------------------------------------
// APP ROLE MANAGEMENT — TIZZYGO ONLY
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
    throw new Error("App must be TIZZYGO");
  }

  if (!Array.isArray(roles)) {
    throw new Error("App roles must be an array");
  }

  const uniqueRoles = [...new Set(roles)];

  if (uniqueRoles.length !== roles.length) {
    throw new Error("Duplicate app roles are not allowed");
  }

  for (const role of uniqueRoles) {
    if (role !== APP_ROLE) {
      throw new Error(`Role "${role}" is not valid for TIZZYGO`);
    }
  }

  const user = await User.findById(userId);

  if (!user) {
    throw new Error("User not found");
  }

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
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  if (app !== APP) {
    throw new Error("App must be TIZZYGO");
  }

  const user = await User.findById(userId);

  if (!user) {
    throw new Error("User not found");
  }

  user.apps = serializeApps(user.apps).filter(
    (entry) => entry.app !== APP,
  );

  await user.save();

  return {
    userId: user._id.toString(),
    apps: serializeApps(user.apps),
  };
}

// ---------------------------------------------------------------------------
// LOGOUT
// ---------------------------------------------------------------------------

export async function logoutUser(
  userId: string,
  sessionTokenHash: string,
) {
  const { UserSession } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const session = await UserSession.findOne({
    userId,
    sessionTokenHash,
    $or: [
      { revokedAt: { $exists: false } },
      { revokedAt: null },
    ],
  });

  if (!session) {
    throw new Error("Session not found");
  }

  session.revokedAt = new Date();

  await session.save();

  return {
    success: true,
    message: "Logged out successfully",
  };
}

// ---------------------------------------------------------------------------
// CURRENT USER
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

  if (!user) {
    throw new Error("User not found");
  }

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
// REFRESH ACCESS TOKEN
// ---------------------------------------------------------------------------

export async function refreshAccessToken(sessionToken: string) {
  const { User, UserSession } = getAuthModels();

  if (!sessionToken) {
    throw new Error("Session token is required");
  }

  const session = await UserSession.findOne({
    sessionTokenHash: hashSessionToken(sessionToken),
    $or: [
      { revokedAt: { $exists: false } },
      { revokedAt: null },
    ],
    expiresAt: {
      $gt: new Date(),
    },
  });

  if (!session) {
    throw new Error("Session expired or invalid");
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