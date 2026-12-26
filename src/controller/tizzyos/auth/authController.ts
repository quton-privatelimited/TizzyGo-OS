import crypto from "crypto";
import type { Request, Response } from "express";

import {
  sendPhoneOTP,
  verifyPhoneOTP,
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
} from "../../../services/tizzyos/auth/userService";

import type { AuthenticatedRequest } from "../../../middleware/authMiddleware";

import {
  getQutonConnectModels,
} from "../../../config/tizzygo/qutonConnectDatabase";

import type {
  AppName,
  AppRole,
} from "../../../models/auth/user.schema";

// ---------------------------------------------------------------------------
// CONSTANTS
// ---------------------------------------------------------------------------

const APP_NAME = "TIZZYOS" as const;

const APP_NAMES: readonly AppName[] = [
  "TIZZYGO",
  "TIZZYOS",
  "LINKEDROP",
];

// ---------------------------------------------------------------------------
// APP ERROR
// ---------------------------------------------------------------------------

export class AppError extends Error {
  public status: number;

  constructor(message: string, status = 400) {
    super(message);
    this.name = "AppError";
    this.status = status;

    Object.setPrototypeOf(this, AppError.prototype);
  }
}

// ---------------------------------------------------------------------------
// HELPERS
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function getBody(req: Request): Record<string, unknown> {
  if (!isRecord(req.body)) {
    return {};
  }

  return req.body;
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function requireStrings(
  body: Record<string, unknown>,
  ...keys: string[]
): string[] {
  return keys.map((key) => {
    const value = body[key];

    if (typeof value !== "string" || !value.trim()) {
      throw new AppError(`${key} is required`);
    }

    return value.trim();
  });
}

function isAppName(value: unknown): value is AppName {
  return (
    typeof value === "string" &&
    APP_NAMES.includes(value as AppName)
  );
}

function getSessionToken(req: Request): string | undefined {
  const value = req.headers["x-session-token"];

  if (typeof value !== "string" || !value.trim()) {
    return undefined;
  }

  return value.trim();
}

function hashSessionToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

// ---------------------------------------------------------------------------
// ADMIN AUTHORIZATION
// ---------------------------------------------------------------------------

async function assertAdmin(userId: string): Promise<void> {
  const { User } = getQutonConnectModels();

  const user = await User.findById(userId)
    .select("role status")
    .lean();

  if (!user) {
    throw new AppError("Admin account not found", 403);
  }

  if (user.status !== "active") {
    throw new AppError("Admin account is not active", 403);
  }

  if (user.role !== "admin" && user.role !== "super_admin") {
    throw new AppError("Admin authorization required", 403);
  }
}

// ---------------------------------------------------------------------------
// ERROR RESPONSE
// ---------------------------------------------------------------------------

function sendError(
  res: Response,
  label: string,
  error: unknown
) {
  console.error(`[TIZZYOS ${label}]`, error);

  const known = error instanceof AppError;

  return res.status(known ? error.status : 500).json({
    success: false,
    message: known
      ? error.message
      : error instanceof Error &&
          error.message &&
          error.message.length < 250
        ? error.message
        : "Something went wrong. Please try again.",
  });
}

// ---------------------------------------------------------------------------
// PUBLIC HANDLER WRAPPER
// ---------------------------------------------------------------------------

function open(
  label: string,
  action: (req: Request) => Promise<object>
) {
  return async (req: Request, res: Response) => {
    try {
      const result = await action(req);

      return res.status(200).json({
        success: true,
        ...result,
      });
    } catch (error) {
      return sendError(res, label, error);
    }
  };
}

// ---------------------------------------------------------------------------
// AUTHENTICATED HANDLER WRAPPER
// ---------------------------------------------------------------------------

function secured(
  label: string,
  action: (
    req: AuthenticatedRequest,
    userId: string
  ) => Promise<object>
) {
  return async (
    req: AuthenticatedRequest,
    res: Response
  ) => {
    try {
      if (
        typeof req.userId !== "string" ||
        !req.userId.trim()
      ) {
        throw new AppError("Authentication required", 401);
      }

      const result = await action(req, req.userId);

      return res.status(200).json({
        success: true,
        ...result,
      });
    } catch (error) {
      return sendError(res, label, error);
    }
  };
}

// ---------------------------------------------------------------------------
// SEND OTP
// POST /auth/send-otp
// PUBLIC
// ---------------------------------------------------------------------------

export const sendOtpHandler = open(
  "Send OTP error",
  async (req) => {
    const body = getBody(req);

    const [phone] = requireStrings(body, "phone");

    if (
      body.app !== undefined &&
      body.app !== APP_NAME
    ) {
      throw new AppError("App must be TIZZYOS");
    }

    return sendPhoneOTP({
      phone,
      deviceName: optionalString(body.deviceName),
      ipAddress: req.ip,
      userAgent: req.get("user-agent"),
    });
  }
);

// ---------------------------------------------------------------------------
// VERIFY OTP
// POST /auth/verify-otp
// PUBLIC
// ---------------------------------------------------------------------------

export const verifyOtpHandler = open(
  "Verify OTP error",
  async (req) => {
    const body = getBody(req);

    const [verificationId, code] = requireStrings(
      body,
      "verificationId",
      "code"
    );

    return verifyPhoneOTP(
      verificationId,
      code
    );
  }
);

// ---------------------------------------------------------------------------
// RESEND OTP
// POST /auth/resend-otp
// PUBLIC
// ---------------------------------------------------------------------------

export const resendOtpHandler = open(
  "Resend OTP error",
  async (req) => {
    const body = getBody(req);

    const [verificationId] = requireStrings(
      body,
      "verificationId"
    );

    return resendOTP(verificationId);
  }
);

// ---------------------------------------------------------------------------
// REFRESH ACCESS TOKEN
// POST /auth/refresh
// PUBLIC — SESSION TOKEN REQUIRED
// ---------------------------------------------------------------------------

export const refresh = open(
  "Refresh token error",
  async (req) => {
    const sessionToken = getSessionToken(req);

    if (!sessionToken) {
      throw new AppError(
        "Session token is required",
        401
      );
    }

    const { accessToken } = await refreshAccessToken(
      sessionToken
    );

    return {
      message: "Access token refreshed successfully.",
      accessToken,
    };
  }
);

// ---------------------------------------------------------------------------
// REQUEST ADD PHONE OTP
// POST /auth/add-phone/request
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const requestAddPhoneHandler = secured(
  "Request add phone error",
  async (req, userId) => {
    const body = getBody(req);

    const [phone] = requireStrings(body, "phone");

    return requestAddPhoneOTP(userId, {
      phone,
    });
  }
);

// ---------------------------------------------------------------------------
// VERIFY ADD PHONE OTP
// POST /auth/add-phone/verify
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const verifyAddPhoneHandler = secured(
  "Verify add phone error",
  async (req, userId) => {
    const body = getBody(req);

    const [verificationId, code] = requireStrings(
      body,
      "verificationId",
      "code"
    );

    // Service signature:
    // verifyAddPhoneOTP(verificationId, code)
    //
    // The service gets the userId from the stored verification record.
    // It must also verify that the verification belongs to the
    // authenticated user.

    return verifyAddPhoneOTP(
      verificationId,
      code
    );
  }
);

// ---------------------------------------------------------------------------
// UPDATE PROFILE
// PATCH /auth/profile
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const updateProfileHandler = secured(
  "Update profile error",
  async (req, userId) => {
    const body = getBody(req);

    return updateUserProfile(
      userId,
      body
    );
  }
);

// ---------------------------------------------------------------------------
// CONFIRM PROFILE PHOTO
// POST /auth/profile/photo/confirm
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const confirmProfilePhotoHandler = secured(
  "Confirm profile photo error",
  async (req, userId) => {
    const body = getBody(req);

    const [filePath] = requireStrings(
      body,
      "filePath"
    );

    return confirmProfilePhotoUpload(
      userId,
      {
        filePath,
      }
    );
  }
);

// ---------------------------------------------------------------------------
// DELETE PROFILE PHOTO
// DELETE /auth/profile/photo
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const deleteProfilePhotoHandler = secured(
  "Delete profile photo error",
  async (_req, userId) => {
    return deleteUserProfilePhoto(userId);
  }
);

// ---------------------------------------------------------------------------
// GET CURRENT USER
// GET /auth/me
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const me = secured(
  "Get current user error",
  async (_req, userId) => {
    const user = await getCurrentUser(userId);

    return {
      user,
    };
  }
);

// ---------------------------------------------------------------------------
// LOGOUT CURRENT DEVICE SESSION
// POST /auth/logout
// AUTHENTICATED
// ---------------------------------------------------------------------------

export const logout = secured(
  "Logout error",
  async (req, userId) => {
    const sessionToken = getSessionToken(req);

    if (!sessionToken) {
      throw new AppError(
        "Session token is required to log out",
        401
      );
    }

    const sessionTokenHash = hashSessionToken(
      sessionToken
    );

    return logoutUser(
      userId,
      sessionTokenHash
    );
  }
);

// ---------------------------------------------------------------------------
// UPDATE USER APP ROLES
// ADMIN ONLY
// ---------------------------------------------------------------------------

export const updateUserAppRoles = secured(
  "Update app roles error",
  async (req, adminId) => {
    await assertAdmin(adminId);

    const body = getBody(req);

    const { userId, app, roles } = body;

    if (
      typeof userId !== "string" ||
      !userId.trim()
    ) {
      throw new AppError("Target user ID is required");
    }

    if (!isAppName(app)) {
      throw new AppError(
        "App must be TIZZYGO, TIZZYOS, or LINKEDROP"
      );
    }

    if (
      !Array.isArray(roles) ||
      !roles.every(
        (role: unknown) => typeof role === "string"
      )
    ) {
      throw new AppError(
        "Roles must be an array of strings"
      );
    }

    // This controller only manages TIZZYOS.
    if (app !== APP_NAME) {
      throw new AppError(
        "This endpoint can only update TIZZYOS roles"
      );
    }

    const result = await setUserAppRoles(
      userId,
      app,
      roles as AppRole[]
    );

    return {
      message: "TIZZYOS roles updated successfully.",
      ...result,
    };
  }
);

// ---------------------------------------------------------------------------
// REMOVE USER APP ASSOCIATION
// ADMIN ONLY
// ---------------------------------------------------------------------------

export const deleteUserApp = secured(
  "Remove app association error",
  async (req, adminId) => {
    await assertAdmin(adminId);

    const body = getBody(req);

    const { userId, app } = body;

    if (
      typeof userId !== "string" ||
      !userId.trim()
    ) {
      throw new AppError("Target user ID is required");
    }

    if (!isAppName(app)) {
      throw new AppError(
        "App must be TIZZYGO, TIZZYOS, or LINKEDROP"
      );
    }

    // This endpoint only removes TIZZYOS membership.
    if (app !== APP_NAME) {
      throw new AppError(
        "This endpoint can only remove TIZZYOS membership"
      );
    }

    const result = await removeUserApp(
      userId,
      app
    );

    return {
      ...result,
      message: "TIZZYOS membership removed successfully.",
    };
  }
);
