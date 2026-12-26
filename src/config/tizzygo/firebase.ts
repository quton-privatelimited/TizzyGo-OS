import path from "path";
import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getStorage } from "firebase-admin/storage";

const serviceAccountPath = path.resolve(
  __dirname,
  "./serviceAccount.json",
);

if (!getApps().length) {
  const serviceAccount = process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    ? JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON)
    : require(serviceAccountPath);

  initializeApp({
    credential: cert(serviceAccount),
    storageBucket:
      process.env.FIREBASE_STORAGE_BUCKET ||
      "tizzygo-os.firebasestorage.app",
  });
}

export const bucket = getStorage().bucket();

/**
 * Delete a file from Firebase Storage by its full path.
 * Silently succeeds if the file does not exist.
 */
export async function deleteFirebaseFile(filePath: string): Promise<void> {
  if (!filePath || typeof filePath !== "string") return;

  try {
    const file = bucket.file(filePath);
    const [exists] = await file.exists();
    if (!exists) return;
    await file.delete();
  } catch (error: unknown) {
    console.error("[FIREBASE DELETE ERROR]", {
      filePath,
      message: error instanceof Error ? error.message : String(error),
    });
    // Do not throw — deletion failure should not break the main flow
  }
}

/**
 * Extract the Firebase storage path from a public URL.
 * Public URL format:
 *   https://storage.googleapis.com/<bucket>/<path>
 */
export function extractPathFromPublicUrl(url: string): string | null {
  if (!url || typeof url !== "string") return null;

  const prefix = `https://storage.googleapis.com/${bucket.name}/`;
  if (!url.startsWith(prefix)) return null;

  return url.slice(prefix.length);
}