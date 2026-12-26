import { Router } from "express";

import {
  sendOtpHandler,
  verifyOtpHandler,
  resendOtpHandler,
  requestAddPhoneHandler,
  verifyAddPhoneHandler,
  updateProfileHandler,
  confirmProfilePhotoHandler,
  deleteProfilePhotoHandler,
  me,
  logout,
  refresh,
} from "../../../controller/tizzygo/auth/authController";

import {
  getThemeColorHandler,
  updateThemeColorHandler,
} from "../../../controller/tizzygo/auth/themeController";

import {
  getProfilePhotoUploadUrl,
} from "../../../controller/tizzygo/auth/upload";

import { authMiddleware } from "../../../middleware/authMiddleware";

const router = Router();

/**
 * =========================
 * PUBLIC AUTH ROUTES
 * =========================
 */

// Step 1: Send OTP to phone number.
// Body: { phone, app?: "TIZZYGO" | "TIZZYOS", deviceName? }
// New user ho ya existing user, dono ke liye yehi route hai.
router.post("/send-otp", sendOtpHandler);

// Step 2: Verify OTP.
// Body: { verificationId, code }
// Phone pehle se registered hai to login hoga,
// registered nahi hai to naya account create hoga.
router.post("/verify-otp", verifyOtpHandler);

// Resend OTP.
// Body: { verificationId }
router.post("/resend-otp", resendOtpHandler);

// Exchange a valid session token for a new access token.
// Header: x-session-token
router.post("/refresh", refresh);

/**
 * =========================
 * PROTECTED AUTH ROUTES
 * =========================
 */

// Get the currently authenticated user's profile.
router.get("/me", authMiddleware, me);

// Revoke the current session.
// Header: x-session-token
router.post("/logout", authMiddleware, logout);

// Phone add/change — Step 1: request OTP.
// Body: { phone }
router.post("/phone/add", authMiddleware, requestAddPhoneHandler);

// Phone add/change — Step 2: verify OTP.
// Body: { verificationId, code }
router.post("/phone/verify", authMiddleware, verifyAddPhoneHandler);

// Update the authenticated user's profile.
router.patch("/profile", authMiddleware, updateProfileHandler);

// [STRIPPED 75 bytes]
// PROFILE PHOTO
// [STRIPPED 75 bytes]

// Step 1: Get signed upload URL for profile photo
router.post(
  "/profile/photo/upload-url",
  authMiddleware,
  getProfilePhotoUploadUrl,
);

// Step 2: Confirm upload and save publicUrl to DB
// Body: { filePath }
router.post(
  "/profile/photo/confirm",
  authMiddleware,
  confirmProfilePhotoHandler,
);

// Delete profile photo (removes from DB + Firebase)
router.delete(
  "/profile/photo",
  authMiddleware,
  deleteProfilePhotoHandler,
);

// [STRIPPED 75 bytes]
// THEME COLOR
// [STRIPPED 75 bytes]

router.get("/theme-color", authMiddleware, getThemeColorHandler);
router.put("/update-theme-color", authMiddleware, updateThemeColorHandler);

export default router;