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
} from "../../../controller/tizzyos/auth/authController";

import { updateAppRoleHandler } from "../../../controller/tizzyos/auth/profileController";

import {
  getThemeColorHandler,
  updateThemeColorHandler,
} from "../../../controller/tizzyos/auth/themeController";

import {
  getProfilePhotoUploadUrl,
} from "../../../controller/tizzyos/auth/upload";

import { authMiddleware } from "../../../middleware/authMiddleware";

const router = Router();

/**
 * =========================
 * PUBLIC AUTH ROUTES
 * =========================
 */

// Step 1: Send OTP to phone. New users must also send tizzyosRoles.
router.post("/send-otp", sendOtpHandler);

// Step 2: Verify OTP. Existing user logs in, new user is created.
router.post("/verify-otp", verifyOtpHandler);

// Resend OTP.
router.post("/resend-otp", resendOtpHandler);

// Exchange a valid session token for a new access token.
router.post("/refresh", refresh);

/**
 * =========================
 * PROTECTED AUTH ROUTES
 * =========================
 */

// Get the currently authenticated user's profile.
router.get("/me", authMiddleware, me);

// Revoke the current session.
router.post("/logout", authMiddleware, logout);

// Update the user's app-specific roles (TIZZYOS only) — admin-protected.
router.post("/update-app-role", authMiddleware, updateAppRoleHandler);

// Phone add/change — Step 1: request OTP.
router.post("/phone/add", authMiddleware, requestAddPhoneHandler);

// Phone add/change — Step 2: verify OTP.
router.post("/phone/verify", authMiddleware, verifyAddPhoneHandler);

// Update the authenticated user's profile.
router.patch("/profile", authMiddleware, updateProfileHandler);

// ---------------------------------------------------------------------------
// PROFILE PHOTO
// ---------------------------------------------------------------------------

router.post(
  "/profile/photo/upload-url",
  authMiddleware,
  getProfilePhotoUploadUrl,
);

router.post(
  "/profile/photo/confirm",
  authMiddleware,
  confirmProfilePhotoHandler,
);

router.delete(
  "/profile/photo",
  authMiddleware,
  deleteProfilePhotoHandler,
);

// Theme + accent color endpoints (preserved).
router.get("/theme-color", authMiddleware, getThemeColorHandler);
router.put("/update-theme-color", authMiddleware, updateThemeColorHandler);

export default router;