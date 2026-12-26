// services/tizzyos/auth/themeService.ts

import mongoose from "mongoose";

import { THEME_OPTIONS, type Theme } from "../../../models/auth/user.schema";
import { getQutonConnectModels } from "../../../config/tizzygo/qutonConnectDatabase";

// ============================================================
// CONSTANTS
// ============================================================

const MAX_COLOR_LENGTH = 50; // same as preferences.color maxlength in user.schema

// ============================================================
// HELPERS
// ============================================================

function getAuthModels() {
  return getQutonConnectModels();
}

function isValidTheme(value: unknown): value is Theme {
  return (
    typeof value === "string" &&
    (THEME_OPTIONS as readonly string[]).includes(value)
  );
}

// ============================================================
// GET THEME + COLOR
// ============================================================

export async function getThemeColor(userId: string) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const user = await User.findById(userId).select("preferences").lean();

  if (!user) {
    throw new Error("User not found");
  }

  return {
    theme: user.preferences?.theme ?? "system",
    color: user.preferences?.color ?? null,
  };
}

// ============================================================
// UPDATE THEME + COLOR (both optional, at least one required)
// ============================================================

interface UpdateThemeColorInput {
  theme?: unknown;
  color?: unknown;
}

export async function updateThemeColor(
  userId: string,
  input: UpdateThemeColorInput,
) {
  const { User } = getAuthModels();

  if (!mongoose.Types.ObjectId.isValid(userId)) {
    throw new Error("Invalid user ID");
  }

  const update: Record<string, unknown> = {};

  // Theme (optional)
  if (input.theme !== undefined) {
    if (!isValidTheme(input.theme)) {
      throw new Error(`Theme must be one of: ${THEME_OPTIONS.join(", ")}`);
    }
    update["preferences.theme"] = input.theme;
  }

  // Color (optional). Send null or "" to clear it.
  if (input.color !== undefined) {
    if (input.color === null) {
      update["preferences.color"] = null;
    } else {
      if (typeof input.color !== "string") {
        throw new Error("Color must be a string or null");
      }
      const trimmed = input.color.trim();
      if (trimmed.length > MAX_COLOR_LENGTH) {
        throw new Error(
          `Color value cannot exceed ${MAX_COLOR_LENGTH} characters`,
        );
      }
      update["preferences.color"] = trimmed || null;
    }
  }

  if (Object.keys(update).length === 0) {
    throw new Error("Provide at least one of: theme, color");
  }

  const user = await User.findByIdAndUpdate(
    userId,
    { $set: update },
    { new: true, runValidators: true },
  )
    .select("preferences")
    .lean();

  if (!user) {
    throw new Error("User not found");
  }

  return {
    theme: user.preferences?.theme ?? "system",
    color: user.preferences?.color ?? null,
    message: "Theme/color updated successfully.",
  };
}