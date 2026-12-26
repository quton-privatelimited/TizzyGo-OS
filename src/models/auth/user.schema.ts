import { Document, Schema } from "mongoose";

export const APP_NAMES = ["TIZZYGO", "TIZZYOS", "LINKEDROP"] as const;
export type AppName = (typeof APP_NAMES)[number];

export const APP_ROLES = {
  TIZZYGO: ["USER"],
  TIZZYOS: ["SELLER", "FWS", "SHIPPING", "CAB", "RENT"],
  LINKEDROP: ["USER"],
} as const;

export type TizzyGoRole = (typeof APP_ROLES.TIZZYGO)[number];
export type TizzyOSRole = (typeof APP_ROLES.TIZZYOS)[number];
export type LinkedropRole = (typeof APP_ROLES.LINKEDROP)[number];
export type AppRole = TizzyGoRole | TizzyOSRole | LinkedropRole;

export const GENDER_OPTIONS = ["male", "female", "non_binary", "prefer_not_to_say"] as const;
export type Gender = (typeof GENDER_OPTIONS)[number];

export const THEME_OPTIONS = ["system", "light", "dark"] as const;
export type Theme = (typeof THEME_OPTIONS)[number];

export interface IUserApp { app: AppName; roles: AppRole[]; }
export interface IUserPreferences { theme: Theme; color?: string; language: string; }

export interface IUser extends Document {
  firstName: string;
  lastName?: string;
  username: string;
  connectAddress: string;
  displayName?: string;
  gender?: Gender | null;
  dateOfBirth?: Date;
  profilePhoto?: string;
  bio?: string;
  role: "super_admin" | "admin" | "team" | "business" | "user";
  status: "pending" | "active" | "suspended" | "disabled";
  apps?: IUserApp[];
  connectVerified: boolean;
  connectVerifiedAt?: Date;
  phone?: string;
  phoneVerified: boolean;
  phoneVerifiedAt?: Date;
  recoveryConnect?: string;
  recoveryConnectVerified: boolean;
  recoveryConnectVerifiedAt?: Date;
  preferences: IUserPreferences;
  termsAccepted: boolean;
  termsAcceptedAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const appSchema = new Schema<IUserApp>(
  {
    app: { type: String, enum: APP_NAMES, required: true },
    roles: {
      type: [String],
      default: [],
      validate: {
        validator: function (this: any, roles: string[]) {
          const allowed = APP_ROLES[this.app as AppName] as readonly string[] | undefined;
          return !!allowed && roles.every((role) => allowed.includes(role));
        },
        message: "Role is not valid for the selected app",
      },
    },
  },
  { _id: false },
);

const preferencesSchema = new Schema<IUserPreferences>(
  {
    theme: { type: String, enum: THEME_OPTIONS, default: "system" },
    color: { type: String, trim: true, maxlength: 50, default: null },
    language: { type: String, trim: true, lowercase: true, default: "en", maxlength: 10 },
  },
  { _id: false },
);

export const userSchema = new Schema<IUser>(
  {
    firstName: { type: String, required: true, trim: true, maxlength: 100 },
    lastName: { type: String, trim: true, maxlength: 100 },
    username: { type: String, required: true, unique: true, lowercase: true, trim: true, minlength: 3, maxlength: 50 },
    connectAddress: { type: String, required: true, unique: true, lowercase: true, trim: true },
    displayName: { type: String, trim: true, maxlength: 200 },
    gender: { type: String, enum: [...GENDER_OPTIONS, null], default: null },
    dateOfBirth: { type: Date },
    profilePhoto: { type: String, trim: true },
    bio: { type: String, trim: true, maxlength: 500, default: "" },
    role: { type: String, enum: ["super_admin", "admin", "team", "business", "user"], default: "user", required: true },
    status: { type: String, enum: ["pending", "active", "suspended", "disabled"], default: "pending" },
    apps: { type: [appSchema], default: [] },
    connectVerified: { type: Boolean, default: false },
    connectVerifiedAt: { type: Date },
    phone: { type: String, trim: true },
    phoneVerified: { type: Boolean, default: false },
    phoneVerifiedAt: { type: Date },
    recoveryConnect: { type: String, lowercase: true, trim: true },
    recoveryConnectVerified: { type: Boolean, default: false },
    recoveryConnectVerifiedAt: { type: Date },
    preferences: { type: preferencesSchema, default: () => ({}) },
    termsAccepted: { type: Boolean, required: true, default: false },
    termsAcceptedAt: { type: Date },
  },
  { timestamps: true },
);

// One verified phone = one account. Partial, so old phone-less users don't clash.
userSchema.index(
  { phone: 1 },
  { unique: true, partialFilterExpression: { phone: { $type: "string" } } },
);