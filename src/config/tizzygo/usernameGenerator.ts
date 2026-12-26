
import crypto from "crypto";

const LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";

const ALL_CHARS = LOWERCASE + UPPERCASE + DIGITS;
const RANDOM_LENGTH = 8;

export type UsernameApp = "TIZZYGO" | "TIZZYOS";

const APP_PREFIX: Record<UsernameApp, string> = {
  TIZZYGO: "tizzygo",
  TIZZYOS: "tizzyos",
};

/**
 * Generates a random suffix containing:
 * - At least one lowercase letter
 * - At least one uppercase letter
 * - At least one digit
 */
function generateRandomSuffix(): string {
  const mandatory = [
    LOWERCASE[crypto.randomInt(LOWERCASE.length)],
    UPPERCASE[crypto.randomInt(UPPERCASE.length)],
    DIGITS[crypto.randomInt(DIGITS.length)],
  ];

  const remaining: string[] = [];

  for (let i = mandatory.length; i < RANDOM_LENGTH; i++) {
    remaining.push(ALL_CHARS[crypto.randomInt(ALL_CHARS.length)]);
  }

  const chars = [...mandatory, ...remaining];

  // Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join("");
}

/**
 * Generate an app-specific username.
 *
 * Examples:
 * TIZZYGO -> tizzygo_aB3xY9k2
 * TIZZYOS -> tizzyos_aB3xY9k2
 */
export function generateRandomUsername(
  app: UsernameApp = "TIZZYGO",
): string {
  const prefix = APP_PREFIX[app];

  if (!prefix) {
    throw new Error("Invalid application name");
  }

  return `${prefix}_${generateRandomSuffix()}`;
}

/**
 * Check username and Connect Address uniqueness
 * against the shared Quton Connect User collection.
 */
export async function generateUniqueUsername(
  UserModel: {
    findOne: (query: Record<string, unknown>) => {
      lean: () => Promise<unknown | null>;
    };
  },
  app: UsernameApp = "TIZZYGO",
  maxAttempts = 20,
): Promise<string> {
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1) {
    throw new Error("maxAttempts must be a positive integer");
  }

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const candidate = generateRandomUsername(app);
    const connectAddress = generateConnectAddress(candidate);

    const existing = await UserModel.findOne({
      $or: [
        { username: candidate.toLowerCase() },
        { connectAddress: connectAddress.toLowerCase() },
      ],
    }).lean();

    if (!existing) {
      return candidate.toLowerCase();
    }
  }

  throw new Error(
    "Could not generate a unique username. Please try again.",
  );
}

/**
 * Generate Quton Connect email address.
 */
export function generateConnectAddress(username: string): string {
  const normalizedUsername = username.trim().toLowerCase();

  if (!normalizedUsername) {
    throw new Error("Username is required");
  }

  return `${normalizedUsername}@quton.com`;
}
