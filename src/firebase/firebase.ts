import { Request, Response } from "express";
import path from "path";

import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getStorage } from "firebase-admin/storage";

import type { AuthenticatedRequest } from '../middleware/authMiddleware';

// 🔥 Step 1: Service account path
const serviceAccountPath = path.resolve(
  __dirname,
  "../config/tizzygo/serviceAccount.json",
);

// 🔥 Step 2: Initialize Firebase only once
if (!getApps().length) {
  initializeApp({
    credential: cert(serviceAccountPath),
    storageBucket: "tizzygo-os.firebasestorage.app",
  });
}

// 🔥 Step 3: Get bucket
const bucket = getStorage().bucket();

// 🔥 Step 4: Controller to generate signed upload URL (products — existing)
export const getUploadUrl = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const { fileName, fileType } = req.body;

    if (!fileName || !fileType) {
      res.status(400).json({
        error: "fileName and fileType required",
      });
      return;
    }

    const file = bucket.file(
      `TizzyGo-OS/Products/${Date.now()}-${path.basename(fileName)}`,
    );

    const [uploadUrl] = await file.getSignedUrl({
      version: "v4",
      action: "write",
      expires: Date.now() + 10 * 60 * 1000,
      contentType: fileType,
    });

    res.json({
      uploadUrl,
      filePath: file.name,
    });
  } catch (error) {
    console.error("Error generating upload URL:", error);

    res.status(500).json({
      error: "Failed to generate upload URL",
    });
  }
};

// 🔥 Step 5: Profile photo upload URL — authenticated user only
const ALLOWED_IMAGE_TYPES = [
  "image/jpeg",
  "image/jpg",
  "image/png",
  "image/webp",
];

const MAX_PROFILE_PHOTO_BYTES = 5 * 1024 * 1024; // 5 MB

export const getProfilePhotoUploadUrl = async (
  req: AuthenticatedRequest,
  res: Response,
): Promise<void> => {
  try {
    if (!req.userId) {
      res.status(401).json({
        success: false,
        message: "Authentication required",
      });
      return;
    }

    const { fileName, fileType, fileSize } = req.body ?? {};

    if (
      typeof fileName !== "string" ||
      !fileName.trim() ||
      typeof fileType !== "string" ||
      !fileType.trim()
    ) {
      res.status(400).json({
        success: false,
        message: "fileName and fileType are required",
      });
      return;
    }

    if (!ALLOWED_IMAGE_TYPES.includes(fileType)) {
      res.status(400).json({
        success: false,
        message: "Only JPEG, PNG, and WebP images are allowed",
      });
      return;
    }

    if (
      typeof fileSize === "number" &&
      fileSize > MAX_PROFILE_PHOTO_BYTES
    ) {
      res.status(400).json({
        success: false,
        message: "Profile photo must be 5 MB or smaller",
      });
      return;
    }

    const safeName = path
      .basename(fileName)
      .replace(/[^a-zA-Z0-9._-]/g, "_");

    const file = bucket.file(
      `TizzyGo-OS/Profiles/${req.userId}/${Date.now()}-${safeName}`,
    );

    const [uploadUrl] = await file.getSignedUrl({
      version: "v4",
      action: "write",
      expires: Date.now() + 10 * 60 * 1000,
      contentType: fileType,
    });

    // Public download URL (bucket must allow public read for Profiles/)
    const publicUrl = `https://storage.googleapis.com/${bucket.name}/${file.name}`;

    res.json({
      success: true,
      uploadUrl,
      filePath: file.name,
      publicUrl,
    });
  } catch (error) {
    console.error("Error generating profile photo upload URL:", error);

    res.status(500).json({
      success: false,
      message: "Failed to generate upload URL",
    });
  }
};

// 🔥 Step 6: Export bucket
export { bucket };