// controller/tizzygo/auth/themeController.ts

import type { Response } from "express";

import {
  getThemeColor,
  updateThemeColor,
} from "../../../services/tizzygo/auth/themeService";

import type { AuthenticatedRequest } from "../../../middleware/authMiddleware";

/**
 * GET THEME + COLOR
 * Returns the authenticated user's current theme and accent color.
 * Requires authMiddleware.
 */
export async function getThemeColorHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const result = await getThemeColor(req.userId);

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Get theme/color error:", error);

    const message =
      error instanceof Error ? error.message : "Unable to fetch theme/color";

    return res.status(message === "User not found" ? 404 : 400).json({
      success: false,
      message,
    });
  }
}

/**
 * UPDATE THEME + COLOR
 * Body: { theme?: "light" | "dark" | "system", color?: string | null }
 * At least one of theme or color is required.
 * Send color: null to clear the accent color.
 * Requires authMiddleware.
 */
export async function updateThemeColorHandler(
  req: AuthenticatedRequest,
  res: Response,
) {
  try {
    if (!req.userId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const { theme, color } = req.body ?? {};

    if (theme === undefined && color === undefined) {
      return res.status(400).json({
        success: false,
        message: "Provide at least one of: theme, color",
      });
    }

    const result = await updateThemeColor(req.userId, { theme, color });

    return res.status(200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Update theme/color error:", error);

    const message =
      error instanceof Error ? error.message : "Unable to update theme/color";

    return res.status(message === "User not found" ? 404 : 400).json({
      success: false,
      message,
    });
  }
}