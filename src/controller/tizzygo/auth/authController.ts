import crypto from "crypto";
import type { Request, Response } from "express";

import {
  sendPhoneOtp,
  verifyPhoneOtp,
  resendOTP,
  logoutUser,
  getCurrentUser,
  refreshAccessToken,
  setUserAppRoles,
  removeUserApp,
  requestAddPhoneOTP,
  verifyAddPhoneOTP,
  updateUserProfile,
  confirmProfilePhotoUpload,
  deleteUserProfilePhoto,
} from "../../../services/tizzygo/auth/userService";

import type { AuthenticatedRequest } from "../../../middleware/authMiddleware";

// TIZZYGO only.
const APP_NAME = "TIZZYGO" as const;
const APP_ROLE = "USER" as const;

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function fail(
  res: Response,
  status: number,
  error: unknown,
  fallback: string,
) {
  return res.status(status).json({
    success: false,
    message: error instanceof Error ? error.message : fallback,
  });
}

function unauthorized(res: Response) {
  return res.status(401).json({
    success: false,
    message: "Authentication required",
  });
}

function invalidBody(res: Response) {
  return res.status(400).json({
    success: false,
    message: "Invalid request body",
  });
}

function validateTargetUserId(
  res: Response,
  userId: unknown,
): userId is string {
  if (typeof userId !== "string" || !userId.trim()) {
    res.status(400).json({
      success: false,
      message: "Target user ID is required",
    });

    return false;
  }

  return true;
}

function validateApp(
  res: Response,
  app: unknown,
): boolean {
  if (app !== undefined && app !== APP_NAME) {
    res.status(400).json({
      success: false,
      message: "App must be TIZZYGO",
    });

    return false;
  }

  return true;
}

// ---------------------------------------------------------------------------
// SEND OTP — STEP 1
// Signup and login use the same OTP flow.
// Body: { phone, app?: "TIZZYGO", deviceName? }
// ---------------------------------------------------------------------------

export async function sendOtpHandler(
  req: Request,
  res: Response,
) {
  try {
    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { phone, app, deviceName } = req.body;

    if (typeof phone !== "string" || !phone.trim()) {
      return res.status(400).json({
        success: false,
        message: "Phone number is required",
      });
    }

    if (!validateApp(res, app)) {
      return;
    }

    if (
      deviceName !== undefined &&
      typeof deviceName !== "string"
    ) {
      return res.status(400).json({
        success: false,
        message: "deviceName must be a string",
      });
    }

    const result = await sendPhoneOtp({
      phone,
      deviceName:
        typeof deviceName === "string"
          ? deviceName.trim().slice(0, 200)
          : undefined,
      ipAddress: req.ip,
      userAgent: req.get("user-agent"),
    });

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Send OTP error:", error);
    return fail(res, 400, error, "Unable to send OTP");
  }
}

// ---------------------------------------------------------------------------
// VERIFY OTP — STEP 2
// Body: { verificationId, code }
// ---------------------------------------------------------------------------

export async function verifyOtpHandler(
  req: Request,
  res: Response,
) {
  try {
    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { verificationId, code } = req.body;

    if (
      typeof verificationId !== "string" ||
      !verificationId.trim() ||
      typeof code !== "string"
    ) {
      return res.status(400).json({
        success: false,
        message: "Verification ID and 6-digit OTP are required",
      });
    }

    if (!/^\d{6}$/.test(code)) {
      return res.status(400).json({
        success: false,
        message: "Enter the 6-digit OTP",
      });
    }

    const result = await verifyPhoneOtp(
      verificationId.trim(),
      code,
    );

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Verify OTP error:", error);
    return fail(res, 400, error, "Unable to verify OTP");
  }
}

// ---------------------------------------------------------------------------
// RESEND OTP
// Body: { verificationId }
// ---------------------------------------------------------------------------

export async function resendOtpHandler(
  req: Request,
  res: Response,
) {
  try {
    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { verificationId } = req.body;

    if (
      typeof verificationId !== "string" ||
      !verificationId.trim()
    ) {
      return res.status(400).json({
        success: false,
        message: "Verification ID is required",
      });
    }

    const result = await resendOTP(verificationId.trim());

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Resend OTP error:", error);
    return fail(res, 400, error, "Unable to resend OTP");
  }
}

// ---------------------------------------------------------------------------
// PHONE NUMBER CHANGE — REQUEST OTP
// Protected route.
// Body: { phone }
// ---------------------------------------------------------------------------

export async function requestAddPhoneHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { phone } = req.body;

    if (typeof phone !== "string" || !phone.trim()) {
      return res.status(400).json({
        success: false,
        message: "Phone number is required",
      });
    }

    const result = await requestAddPhoneOTP(
      req.userId,
      { phone },
    );

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Request add phone error:", error);
    return fail(
      res,
      400,
      error,
      "Unable to send phone verification OTP",
    );
  }
}

// ---------------------------------------------------------------------------
// PHONE NUMBER CHANGE — VERIFY OTP
// Protected route.
// Body: { verificationId, code }
// ---------------------------------------------------------------------------

export async function verifyAddPhoneHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { verificationId, code } = req.body;

    if (
      typeof verificationId !== "string" ||
      !verificationId.trim() ||
      typeof code !== "string"
    ) {
      return res.status(400).json({
        success: false,
        message: "Verification ID and 6-digit OTP are required",
      });
    }

    if (!/^\d{6}$/.test(code)) {
      return res.status(400).json({
        success: false,
        message: "Enter the 6-digit OTP",
      });
    }

    const result = await verifyAddPhoneOTP(
      req.userId,
      verificationId.trim(),
      code,
    );

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Verify add phone error:", error);
    return fail(
      res,
      400,
      error,
      "Unable to verify phone number",
    );
  }
}

// ---------------------------------------------------------------------------
// PROFILE UPDATE
// Protected route.
// ---------------------------------------------------------------------------

export async function updateProfileHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const {
      firstName,
      lastName,
      displayName,
      username,
      connectAddress,
      dateOfBirth,
      gender,
      bio,
      recoveryConnect,
      preferences,
    } = req.body;

    if (
      preferences !== undefined &&
      !isRecord(preferences)
    ) {
      return res.status(400).json({
        success: false,
        message: "preferences must be an object",
      });
    }

    const result = await updateUserProfile(
      req.userId,
      {
        firstName: firstName as string | undefined,
        lastName: lastName as string | undefined,
        displayName: displayName as string | undefined,
        username: username as string | undefined,
        connectAddress: connectAddress as string | undefined,
        dateOfBirth: dateOfBirth as string | Date | undefined,
        gender: gender as string | null | undefined,
        bio: bio as string | undefined,
        recoveryConnect: recoveryConnect as string | undefined,
        preferences: preferences as
          | {
              theme?: string;
              color?: string | null;
              language?: string;
            }
          | undefined,
      },
    );

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Update profile error:", error);
    return fail(res, 400, error, "Unable to update profile");
  }
}

// ---------------------------------------------------------------------------
// PROFILE PHOTO — CONFIRM UPLOAD
// Protected route.
// Body: { filePath }
// ---------------------------------------------------------------------------

export async function confirmProfilePhotoHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { filePath } = req.body;

    if (
      typeof filePath !== "string" ||
      !filePath.trim()
    ) {
      return res.status(400).json({
        success: false,
        message: "filePath is required",
      });
    }

    const result = await confirmProfilePhotoUpload(
      req.userId,
      { filePath: filePath.trim() },
    );

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Confirm profile photo error:", error);
    return fail(
      res,
      400,
      error,
      "Unable to confirm profile photo",
    );
  }
}

// ---------------------------------------------------------------------------
// PROFILE PHOTO — DELETE
// Protected route.
// ---------------------------------------------------------------------------

export async function deleteProfilePhotoHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    const result = await deleteUserProfilePhoto(req.userId);

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Delete profile photo error:", error);
    return fail(
      res,
      400,
      error,
      "Unable to delete profile photo",
    );
  }
}

// ---------------------------------------------------------------------------
// GET CURRENT USER
// Protected route.
// ---------------------------------------------------------------------------

export async function me(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    const user = await getCurrentUser(req.userId);

    return res.status(200).json({
      success: true,
      user,
    });
  } catch (error) {
    console.error("Get current user error:", error);
    return fail(res, 404, error, "User not found");
  }
}

// ---------------------------------------------------------------------------
// REFRESH ACCESS TOKEN
// Header: x-session-token
// ---------------------------------------------------------------------------

export async function refresh(
  req: Request,
  res: Response,
) {
  try {
    const sessionToken = req.headers["x-session-token"];

    if (
      typeof sessionToken !== "string" ||
      !sessionToken.trim()
    ) {
      return res.status(401).json({
        success: false,
        message: "Session token is required",
      });
    }

    const result = await refreshAccessToken(
      sessionToken.trim(),
    );

    return res.status(200).json({
      success: true,
      message: "Access token refreshed successfully.",
      accessToken: result.accessToken,
    });
  } catch (error) {
    console.error("Refresh token error:", error);
    return fail(
      res,
      401,
      error,
      "Unable to refresh access token",
    );
  }
}

// ---------------------------------------------------------------------------
// LOGOUT — CURRENT DEVICE SESSION ONLY
// Header: x-session-token
// ---------------------------------------------------------------------------

export async function logout(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    const sessionToken = req.headers["x-session-token"];

    if (
      typeof sessionToken !== "string" ||
      !sessionToken.trim()
    ) {
      return res.status(401).json({
        success: false,
        message: "Session token is required",
      });
    }

    const sessionTokenHash = crypto
      .createHash("sha256")
      .update(sessionToken.trim())
      .digest("hex");

    const result = await logoutUser(
      req.userId,
      sessionTokenHash,
    );

    return res.status(200).json({
      ...result,
      success: true,
    });
  } catch (error) {
    console.error("Logout error:", error);
    return fail(res, 400, error, "Unable to logout");
  }
}

// ---------------------------------------------------------------------------
// ADMIN: SET TIZZYGO ROLE
// Body: { userId, app?: "TIZZYGO", roles?: ["USER"] }
//
// IMPORTANT:
// This handler must be protected by your admin authorization middleware
// in the router. Authentication alone is not admin authorization.
// ---------------------------------------------------------------------------

export async function updateUserAppRoles(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { userId, app, roles } = req.body;

    if (!validateTargetUserId(res, userId)) {
      return;
    }

    if (!validateApp(res, app)) {
      return;
    }

    if (
      roles !== undefined &&
      (
        !Array.isArray(roles) ||
        !roles.every((role: unknown) => role === APP_ROLE)
      )
    ) {
      return res.status(400).json({
        success: false,
        message: 'Roles must be ["USER"]',
      });
    }

    const result = await setUserAppRoles(
      userId,
      APP_NAME,
      [APP_ROLE],
    );

    return res.status(200).json({
      success: true,
      message: "TIZZYGO app role updated successfully",
      ...result,
    });
  } catch (error) {
    console.error("Update app roles error:", error);
    return fail(
      res,
      400,
      error,
      "Unable to update app roles",
    );
  }
}

// ---------------------------------------------------------------------------
// ADMIN: REMOVE TIZZYGO ASSOCIATION
// Body: { userId, app?: "TIZZYGO" }
//
// This removes only TIZZYGO membership.
// It must be protected by admin authorization middleware.
// It does not delete the shared account if other app memberships remain.
// ---------------------------------------------------------------------------

export async function deleteUserApp(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return unauthorized(res);
    }

    if (!isRecord(req.body)) {
      return invalidBody(res);
    }

    const { userId, app } = req.body;

    if (!validateTargetUserId(res, userId)) {
      return;
    }

    if (!validateApp(res, app)) {
      return;
    }

    const result = await removeUserApp(
      userId,
      APP_NAME,
    );

    return res.status(200).json({
      success: true,
      message: "TIZZYGO app association removed successfully",
      ...result,
    });
  } catch (error) {
    console.error("Remove app association error:", error);
    return fail(
      res,
      400,
      error,
      "Unable to remove app association",
    );
  }
}
