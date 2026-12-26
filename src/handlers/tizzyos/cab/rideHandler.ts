// src\handlers\tizzyos\cab\rideHandler.ts (backend)

import { Server, Socket } from "socket.io";
import {
  RideSocketService,
  SocketIdentity,
} from "../../../socket/tizzyos/cab/rideSocket";
import { RideLocationService } from "../../../services/tizzyos/cab/rideLocationService";
import { RideDispatchService } from "../../../services/tizzyos/cab/rideDispatchService";
import driverStatusService from "../../../services/tizzyos/cab/rideOnlineDriverService";

// ⚠️ ADJUST THIS IMPORT PATH to your actual auth/token.ts location.
// Your project shows it as `token.ts` next to auth code.
import { verifyAccessToken } from "../../../config/tizzygo/jwt";

// ⚠️ ADJUST THIS IMPORT PATH to your actual qutonConnectConnection.ts.
import { getQutonConnectModels } from "../../../config/tizzygo/qutonConnectDatabase";

interface AuthenticateData {
  // Kept optional for backward compatibility with older clients.
  // Identity is NO LONGER taken from here — always derived server-side.
  userId?: string;
  userType?: "customer" | "driver";
  token?: string;
}

interface DriverResponseData {
  requestId: string;
  action: "accept" | "reject";
}

const processingResponses = new Set<string>();

let dispatchServiceInstance: RideDispatchService | null = null;

const getDispatchService = (): RideDispatchService => {
  if (!dispatchServiceInstance) {
    dispatchServiceInstance = new RideDispatchService();
  }
  return dispatchServiceInstance;
};

// ------------------------------------------------------------------
// CAB authorization helper — the single source of truth.
// ------------------------------------------------------------------

interface AuthorizedUser {
  userId: string;
  userType: "driver" | "customer";
  isCabDriver: boolean;
}

interface AuthorizationError {
  error: string;
}

/**
 * Verify the JWT with the existing Quton Connect verifier, look up
 * the user in the Quton Connect MongoDB, enforce account rules, and
 * determine authorized internal identity.
 *
 * The CAB role maps to internal `userType: "driver"`.
 * TIZZYGO access maps to internal `userType: "customer"`.
 */
async function authorizeSocket(
  socket: Socket,
  data: AuthenticateData | undefined,
): Promise<AuthorizedUser | AuthorizationError> {
  const token =
    (data && typeof data.token === "string" && data.token) ||
    (socket.handshake.auth && (socket.handshake.auth as any).token) ||
    (socket.handshake.headers &&
      (socket.handshake.headers.authorization || "").replace(
        /^Bearer\s+/i,
        "",
      ));

  if (!token || typeof token !== "string") {
    return { error: "Missing authentication token" };
  }

  let payload: { sub: string; type: "access"; role: string };
  try {
    payload = verifyAccessToken(token);
  } catch (err: any) {
    return { error: `Invalid token: ${err?.message || "verification failed"}` };
  }

  const userId = payload.sub;
  if (!userId) {
    return { error: "Token missing sub" };
  }

  // Load from Quton Connect DB.
  let user: any;
  try {
    const { User } = getQutonConnectModels();
    user = await User.findById(userId)
      .select("apps status connectVerified termsAccepted")
      .lean();
  } catch (err: any) {
    console.error(
      "[SOCKET AUTH] Quton Connect User lookup failed:",
      err?.message,
    );
    return { error: "Authentication service unavailable" };
  }

  if (!user) {
    return { error: "User not found" };
  }

  const apps: Array<{ app: string; roles: string[] }> = Array.isArray(user.apps)
    ? user.apps
    : [];

  const tizzyos = apps.find((a) => a?.app === "TIZZYOS");
  const tizzygo = apps.find((a) => a?.app === "TIZZYGO");

  const isCabDriver = Boolean(
    tizzyos && Array.isArray(tizzyos.roles) && tizzyos.roles.includes("CAB"),
  );

  if (isCabDriver) {
    // Cross-check: if client sent a conflicting userId, reject.
    if (data?.userId && data.userId !== userId) {
      return { error: "Token/userId mismatch" };
    }
    return { userId, userType: "driver", isCabDriver: true };
  }

  if (tizzygo) {
    if (data?.userId && data.userId !== userId) {
      return { error: "Token/userId mismatch" };
    }
    return { userId, userType: "customer", isCabDriver: false };
  }

  return {
    error: "User is not authorized for TIZZYOS CAB or TIZZYGO socket access",
  };
}

// ------------------------------------------------------------------
// Socket handlers
// ------------------------------------------------------------------

export const socketHandlers = (io: Server): void => {
  const socketService = RideSocketService.getInstance();
  socketService.initialize(io);

  const locationService = new RideLocationService();

  io.on("connection", (socket: Socket) => {
    console.log("🔌 [BACKEND] Socket connected:", socket.id);

    // =====================================================
    // AUTHENTICATION
    // =====================================================
    socket.on("authenticate", async (data: AuthenticateData) => {
      console.log("🔐 [BACKEND] Authentication received:", {
        socketId: socket.id,
        hasToken: Boolean(
          data?.token ||
          (socket.handshake.auth && (socket.handshake.auth as any).token),
        ),
      });

      try {
        const result = await authorizeSocket(socket, data);

        if ("error" in result) {
          console.warn("🔐 [BACKEND] Auth rejected:", result.error);
          socket.emit("auth-error", { message: result.error });
          return;
        }

        const { userId, userType, isCabDriver } = result;

        // Driver-status upsert only for CAB drivers.
        if (isCabDriver) {
          const RideDriverStatus =
            require("../../../models/tizzyos/cab/rideDriverStatus").default;
          try {
            await RideDriverStatus.findOneAndUpdate(
              { userId },
              {
                isOnline: true,
                socketId: socket.id,
                lastSeen: new Date(),
              },
              { upsert: true, new: true },
            );
          } catch (dbErr: any) {
            console.warn(
              "[SOCKET AUTH] RideDriverStatus upsert failed:",
              dbErr?.message,
            );
            // Non-fatal for auth itself.
          }
        }

        // Store the authoritative identity.
        const identity: SocketIdentity = {
          userId,
          userType,
          isCabDriver,
          authenticatedAt: Date.now(),
        };
        socketService.setSocketIdentity(socket, identity);

        // Verify map state before announcing success.
        const stored = socketService.getSocketIdentity(socket.id);
        if (!stored || stored.userId !== userId) {
          console.error("🔐 [BACKEND] Identity map verification failed", {
            socketId: socket.id,
            expectedUserId: userId,
          });
          socket.emit("auth-error", {
            message: "Authentication could not be completed",
          });
          return;
        }

        socket.emit("auth-success", {
          success: true,
          userId,
          userType,
          message: "Authenticated successfully",
        });

        console.log("🔐 [BACKEND] Authentication successful:", {
          socketId: socket.id,
          userId,
          userType,
          isCabDriver,
        });
      } catch (err: any) {
        console.error("🔐 [BACKEND] Authentication failed:", err?.message);
        socket.emit("auth-error", { message: "Authentication failed" });
      }
    });

    // =====================================================
    // JOIN / LEAVE BOOKING ROOM (authorized)
    // =====================================================
    socket.on("join-booking-room", async (data: { bookingId: string }) => {
      const bookingId = data?.bookingId;
      if (!bookingId) return;

      const identity = socketService.getSocketIdentity(socket.id);
      if (!identity) {
        socket.emit("error", { message: "Not authenticated" });
        return;
      }

      try {
        const Booking =
          require("../../../models/tizzyos/cab/rideBooking").default;
        const booking = await Booking.findOne({ bookingId })
          .select("customerId driverId")
          .lean();

        if (!booking) {
          socket.emit("error", { message: "Booking not found" });
          return;
        }

        const isCustomerOwner =
          booking.customerId?.toString() === identity.userId;
        const isAssignedDriver =
          booking.driverId?.toString() === identity.userId;

        if (!isCustomerOwner && !isAssignedDriver) {
          socket.emit("error", {
            message: "Not authorized for this booking",
          });
          return;
        }

        const room = `booking_${bookingId}`;
        socket.join(room);
        console.log(`📡 [BACKEND] ${socket.id} joined booking room ${room}`);
      } catch (err: any) {
        console.error("[join-booking-room] failed:", err?.message);
        socket.emit("error", { message: "Failed to join booking room" });
      }
    });

    socket.on("leave-booking-room", (data: { bookingId: string }) => {
      if (!data?.bookingId) return;
      const room = `booking_${data.bookingId}`;
      socket.leave(room);
      console.log(`📡 [BACKEND] ${socket.id} left booking room ${room}`);
    });

    // =====================================================
    // DRIVER REGISTER
    // =====================================================
    socket.on("driver:register", async (data: { userId?: string }) => {
      try {
        const identity = socketService.getSocketIdentity(socket.id);

        if (!identity) {
          socket.emit("driver:error", {
            success: false,
            message: "Not authenticated",
          });
          return;
        }

        if (!identity.isCabDriver || identity.userType !== "driver") {
          socket.emit("driver:error", {
            success: false,
            message: "Not authorized as CAB driver",
          });
          return;
        }

        // If client sent a userId, it MUST match the verified identity.
        if (data?.userId && data.userId !== identity.userId) {
          socket.emit("driver:error", {
            success: false,
            message: "userId mismatch",
          });
          return;
        }

        const userId = identity.userId;

        await driverStatusService.updateSocketId(userId, socket.id);
        socket.join(`driver-${userId}`);

        const status = await driverStatusService.getDriverStatus(userId);

        socket.emit("driver:registered", {
          success: true,
          message: "Driver registered successfully",
          data: status,
        });

        console.log(`🚗 [BACKEND] Driver ${userId} registered: ${socket.id}`);
      } catch (err: any) {
        console.error("🚗 [BACKEND] Driver registration failed:", err?.message);
        socket.emit("driver:error", {
          success: false,
          message: "Failed to register driver",
        });
      }
    });

    // =====================================================
    // DRIVER STATUS CHANGED
    // =====================================================
    socket.on(
      "driver:status-changed",
      async (data: {
        userId?: string;
        isOnline: boolean;
        isAvailable: boolean;
      }) => {
        try {
          const identity = socketService.getSocketIdentity(socket.id);
          if (!identity || !identity.isCabDriver) {
            socket.emit("error", { message: "Not authorized" });
            return;
          }

          if (data?.userId && data.userId !== identity.userId) {
            socket.emit("error", { message: "Not authorized" });
            return;
          }

          const RideDriverStatus =
            require("../../../models/tizzyos/cab/rideDriverStatus").default;

          await RideDriverStatus.findOneAndUpdate(
            { userId: identity.userId },
            {
              userId: identity.userId,
              isOnline: data.isOnline,
              isAvailable: data.isAvailable,
              socketId: socket.id,
              lastSeen: new Date(),
            },
            { upsert: true, new: true },
          );

          io.emit("driver:status-changed", {
            userId: identity.userId,
            isOnline: data.isOnline,
            isAvailable: data.isAvailable,
            lastSeen: new Date().toISOString(),
          });
        } catch (err: any) {
          console.error("Driver status change failed:", err?.message);
          socket.emit("error", {
            message: "Failed to update driver status",
          });
        }
      },
    );

    // =====================================================
    // DRIVER LOCATION UPDATE
    // =====================================================
    socket.on("driver-location-update", async (data: any) => {
      try {
        const identity = socketService.getSocketIdentity(socket.id);
        if (!identity || !identity.isCabDriver) {
          socket.emit("error", { message: "Not authorized" });
          return;
        }

        await locationService.updateDriverLocation({
          ...(data || {}),
          userId: identity.userId,
        });
      } catch (err: any) {
        console.error("Driver location update failed:", err?.message);
        socket.emit("error", {
          message: "Failed to update location",
        });
      }
    });

    // =====================================================
    // DRIVER STATUS UPDATE
    // =====================================================
    socket.on("driver-status-update", async (data: any) => {
      try {
        const identity = socketService.getSocketIdentity(socket.id);
        if (!identity || !identity.isCabDriver) {
          socket.emit("error", { message: "Not authorized" });
          return;
        }

        const RideDriverStatus =
          require("../../../models/tizzyos/cab/rideDriverStatus").default;

        await RideDriverStatus.findOneAndUpdate(
          { userId: identity.userId },
          {
            isAvailable: Boolean(data?.isAvailable),
            lastSeen: new Date(),
          },
          { upsert: true, new: true },
        );

        socket.emit("status-updated", {
          isAvailable: Boolean(data?.isAvailable),
          message: "Status updated successfully",
        });
      } catch (err: any) {
        console.error("Driver status update failed:", err?.message);
        socket.emit("error", {
          message: "Failed to update status",
        });
      }
    });

    // =====================================================
    // DRIVER RESPONSE: ACCEPT / REJECT
    // =====================================================
    socket.on("driver-response", async (data: DriverResponseData) => {
      const requestId = data?.requestId;
      const action = data?.action;

      console.log("🎯 [BACKEND] Driver response received:", {
        socketId: socket.id,
        requestId,
        action,
      });

      if (!requestId || !["accept", "reject"].includes(action)) {
        socket.emit("error", { message: "Invalid driver response" });
        return;
      }

      const identity = socketService.getSocketIdentity(socket.id);
      if (!identity || !identity.isCabDriver) {
        console.error(
          "🎯 [BACKEND] Not an authenticated CAB driver:",
          socket.id,
        );
        socket.emit("error", { message: "Not authenticated" });
        return;
      }

      const userId = identity.userId;
      const key = `${requestId}-${action}`;

      if (processingResponses.has(key)) {
        socket.emit("error", {
          message: "Request already being processed",
        });
        return;
      }
      processingResponses.add(key);

      try {
        const RideRequest =
          require("../../../models/tizzyos/cab/rideRequest").default;

        const request = await RideRequest.findById(requestId);

        if (!request) {
          socket.emit("error", { message: "Request not found" });
          return;
        }

        if (request.status !== "pending") {
          socket.emit("error", {
            message: `Request is no longer pending. Current status: ${request.status}`,
          });
          return;
        }

        if (request.driverId?.toString() !== userId) {
          socket.emit("error", {
            message: "Not authorized for this request",
          });
          return;
        }

        if (request.expiresAt) {
          const expiry = new Date(request.expiresAt).getTime();
          if (!Number.isNaN(expiry) && Date.now() > expiry) {
            socket.emit("error", { message: "Request has expired" });
            return;
          }
        }

        const dispatchService = getDispatchService();

        if (action === "accept") {
          await dispatchService.handleDriverAccept(
            request.bookingId,
            requestId,
          );
          socket.emit("response-processed", {
            action: "accept",
            message: "Ride accepted successfully",
          });
        } else {
          await dispatchService.handleDriverReject(
            request.bookingId,
            requestId,
          );
          socket.emit("response-processed", {
            action: "reject",
            message: "Ride rejected successfully",
          });
        }
      } catch (err: any) {
        console.error("🎯 [BACKEND] Driver response failed:", err?.message);
        socket.emit("error", {
          message: "Failed to process response",
        });
      } finally {
        setTimeout(() => {
          processingResponses.delete(key);
        }, 5000);
      }
    });

    // =====================================================
    // CUSTOMER LOCATION UPDATE
    // =====================================================
    socket.on("customer-location-update", async (data: any) => {
      try {
        const identity = socketService.getSocketIdentity(socket.id);
        if (!identity || identity.userType !== "customer") {
          socket.emit("error", { message: "Not authorized" });
          return;
        }
        console.log(
          `👤 [BACKEND] Customer location update: ${identity.userId}`,
          data,
        );
      } catch (err: any) {
        console.error("Customer location update failed:", err?.message);
        socket.emit("error", {
          message: "Failed to update customer location",
        });
      }
    });

    // =====================================================
    // DISCONNECT
    // =====================================================
    socket.on("disconnect", async () => {
      console.log("🔌 [BACKEND] Socket disconnected:", socket.id);

      const identity = socketService.getSocketIdentity(socket.id);

      try {
        if (identity && identity.isCabDriver) {
          try {
            await driverStatusService.clearSocketId(identity.userId, socket.id);

            const RideDriverStatus =
              require("../../../models/tizzyos/cab/rideDriverStatus").default;

            await RideDriverStatus.findOneAndUpdate(
              { userId: identity.userId, socketId: socket.id },
              {
                isOnline: false,
                socketId: null,
                lastSeen: new Date(),
              },
              { new: true },
            );
          } catch (err: any) {
            console.error("[disconnect] driver cleanup failed:", err?.message);
          }
        }
      } finally {
        socketService.handleDisconnect(socket);
      }
    });
  });
};
