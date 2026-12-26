import mongoose, { Document, Schema } from "mongoose";

export type VerificationPurpose =
  | "connect_verification"
  | "phone_verification"
  | "recovery_verification";

export interface IVerificationCode extends Document {
  userId?: mongoose.Types.ObjectId;
  destination: string;
  codeHash?: string;
  purpose: VerificationPurpose;
  expiresAt: Date;
  attempts: number;
  verifiedAt?: Date;
  consumedAt?: Date;
  resendCount: number;
  lastResentAt?: Date;
  // Temporary data for unified phone OTP auth, used before OTP verification.
  signupData?: {
    app?: "TIZZYGO" | "TIZZYOS";
    deviceName?: string;
    ipAddress?: string;
    userAgent?: string;
    devOtpBypass?: boolean;
  };
  createdAt: Date;
  updatedAt: Date;
}

export const verificationCodeSchema = new Schema<IVerificationCode>(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", index: true },
    destination: { type: String, required: true, trim: true, index: true },
    codeHash: { type: String, required: false },
    purpose: {
      type: String,
      enum: [
        "connect_verification",
        "phone_verification",
        "recovery_verification",
      ],
      required: true,
      index: true,
    },
    expiresAt: { type: Date, required: true, index: true },
    attempts: { type: Number, default: 0 },
    verifiedAt: { type: Date },
    consumedAt: { type: Date },
    resendCount: { type: Number, default: 0 },
    lastResentAt: { type: Date },
    signupData: {
      app: { type: String, enum: ["TIZZYGO", "TIZZYOS"] },
      deviceName: { type: String },
      ipAddress: { type: String },
      userAgent: { type: String },
      devOtpBypass: {
        type: Boolean,
        default: false,
      },
    },
  },
  { timestamps: true },
);

verificationCodeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
verificationCodeSchema.index({
  purpose: 1,
  destination: 1,
  expiresAt: 1,
  verifiedAt: 1,
});
verificationCodeSchema.index({
  purpose: 1,
  userId: 1,
  expiresAt: 1,
  verifiedAt: 1,
});
