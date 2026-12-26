
import { Server, Socket } from "socket.io";
import { getRideLiveTracking } from "../../../services/tizzyos/cab/rideLiveTrackingService";
import { RideSocketService } from "../../../socket/tizzyos/cab/rideSocket";

// Active tracking: bookingId -> customer socket IDs
const rideTrackingRooms = new Map<string, Set<string>>();

// Driver -> active quote
const driverRideMap = new Map<string, string>();

// Driver -> latest location
const driverLocationCache = new Map<string, any>();

// Socket -> booking and quote, for correct cleanup
const socketTrackingMap = new Map<
  string,
  { bookingId: string; quoteId: string; userId: string }
>();

const SOCKET_ERROR_MESSAGES: Record<string, string> = {
  BOOKING_ID_REQUIRED: "Booking ID is required",
  QUOTE_ID_REQUIRED: "Quote ID is required",
  BOOKING_NOT_FOUND: "Booking not found",
  UNAUTHORIZED: "You are not authorized to track this ride",
  NO_DRIVER_ASSIGNED: "No driver assigned to this ride",
  RIDE_NOT_TRACKABLE: "Ride is not in a trackable state",
  RIDE_ALREADY_COMPLETED: "This ride has already been completed or cancelled",
};

function getVerifiedIdentity(socket: Socket) {
  // Identity must be set by the existing JWT-authenticated rideHandler.
  return socket.data?.identity ?? null;
}

function emitError(
  socket: Socket,
  event: string,
  message: string,
) {
  socket.emit(event, {
    success: false,
    message,
    event,
  });
}

function isValidCoordinate(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export const rideLiveTrackingHandler = (io: Server) => {
  io.on("connection", (socket: Socket) => {
    console.log("🔌 [LiveTracking] Client connected:", socket.id);

    // IMPORTANT:
    // No separate "authenticate" listener here.
    // rideHandler is responsible for JWT verification and identity setup.

    // ============================================================
    // DRIVER: START LIVE LOCATION
    // ============================================================
    socket.on("driver:live:start", async (data) => {
      try {
        const identity = getVerifiedIdentity(socket);

        if (
          !identity ||
          identity.userType !== "driver" ||
          identity.isCabDriver !== true
        ) {
          emitError(
            socket,
            "driver:live:error",
            "Unauthorized: Verified CAB driver login required",
          );
          return;
        }

        const driverId = identity.userId;
        const { quoteId, latitude, longitude, heading, speed } = data ?? {};

        if (!quoteId || typeof quoteId !== "string") {
          emitError(socket, "driver:live:error", "Quote ID is required");
          return;
        }

        if (
          !isValidCoordinate(latitude) ||
          !isValidCoordinate(longitude) ||
          latitude < -90 ||
          latitude > 90 ||
          longitude < -180 ||
          longitude > 180
        ) {
          emitError(socket, "driver:live:error", "Invalid location coordinates");
          return;
        }

        driverRideMap.set(driverId, quoteId);

        socket.join(`ride_${quoteId}`);
        socket.join(`driver_${driverId}`);

        const location = {
          latitude,
          longitude,
          heading: heading ?? 0,
          speed: speed ?? 0,
          timestamp: new Date().toISOString(),
        };

        driverLocationCache.set(driverId, location);

        io.to(`ride_${quoteId}`).emit("driver:live:location", {
          driverId,
          quoteId,
          ...location,
          event: "driver:live:location",
        });

        socket.emit("driver:live:started", {
          success: true,
          message: "Live tracking started",
          quoteId,
          event: "driver:live:started",
        });

        console.log(
          `🚗 [LiveTracking] Driver ${driverId} started tracking ${quoteId}`,
        );
      } catch (error) {
        console.error("[LiveTracking] driver:live:start error:", error);
        emitError(
          socket,
          "driver:live:error",
          "Failed to start live tracking",
        );
      }
    });

    // ============================================================
    // DRIVER: UPDATE LIVE LOCATION
    // ============================================================
    socket.on("driver:live:update", async (data) => {
      try {
        const identity = getVerifiedIdentity(socket);

        if (
          !identity ||
          identity.userType !== "driver" ||
          identity.isCabDriver !== true
        ) {
          emitError(
            socket,
            "driver:live:error",
            "Unauthorized: Verified CAB driver login required",
          );
          return;
        }

        const driverId = identity.userId;

        // Never trust a client-supplied driverId.
        if (data?.driverId && data.driverId !== driverId) {
          emitError(
            socket,
            "driver:live:error",
            "Unauthorized: Driver ID mismatch",
          );
          return;
        }

        const activeQuoteId = driverRideMap.get(driverId);

        if (!activeQuoteId) {
          emitError(
            socket,
            "driver:live:error",
            "No active live tracking session found",
          );
          return;
        }

        if (
          !isValidCoordinate(data?.latitude) ||
          !isValidCoordinate(data?.longitude) ||
          data.latitude < -90 ||
          data.latitude > 90 ||
          data.longitude < -180 ||
          data.longitude > 180
        ) {
          emitError(
            socket,
            "driver:live:error",
            "Invalid location coordinates",
          );
          return;
        }

        // If supplied, quoteId must match the driver's active quote.
        if (data.quoteId && data.quoteId !== activeQuoteId) {
          emitError(
            socket,
            "driver:live:error",
            "Quote ID does not match active ride",
          );
          return;
        }

        const location: any = {
          latitude: data.latitude,
          longitude: data.longitude,
          heading: data.heading ?? 0,
          speed: data.speed ?? 0,
          accuracy: data.accuracy,
          timestamp: new Date().toISOString(),
        };

        if (data.bearing !== undefined) location.bearing = data.bearing;
        if (data.altitude !== undefined) location.altitude = data.altitude;
        if (data.batteryLevel !== undefined) {
          location.batteryLevel = data.batteryLevel;
        }
        if (data.networkType !== undefined) {
          location.networkType = data.networkType;
        }
        if (data.isMockLocation !== undefined) {
          location.isMockLocation = data.isMockLocation;
        }
        if (data.provider !== undefined) {
          location.provider = data.provider;
        }

        driverLocationCache.set(driverId, location);

        io.to(`ride_${activeQuoteId}`).emit("driver:live:location", {
          driverId,
          quoteId: activeQuoteId,
          ...location,
          event: "driver:live:location",
        });

        socket.emit("driver:live:ack", {
          success: true,
          timestamp: location.timestamp,
          event: "driver:live:ack",
        });
      } catch (error) {
        console.error("[LiveTracking] driver:live:update error:", error);
        emitError(
          socket,
          "driver:live:error",
          "Failed to update driver location",
        );
      }
    });

    // ============================================================
    // DRIVER: STOP LIVE LOCATION
    // ============================================================
    socket.on("driver:live:stop", async (data) => {
      try {
        const identity = getVerifiedIdentity(socket);

        if (
          !identity ||
          identity.userType !== "driver" ||
          identity.isCabDriver !== true
        ) {
          emitError(
            socket,
            "driver:live:error",
            "Unauthorized: Verified CAB driver login required",
          );
          return;
        }

        const driverId = identity.userId;

        if (data?.driverId && data.driverId !== driverId) {
          emitError(
            socket,
            "driver:live:error",
            "Unauthorized: Driver ID mismatch",
          );
          return;
        }

        const activeQuoteId = driverRideMap.get(driverId);

        if (activeQuoteId) {
          if (data?.quoteId && data.quoteId !== activeQuoteId) {
            emitError(
              socket,
              "driver:live:error",
              "Quote ID does not match active ride",
            );
            return;
          }

          io.to(`ride_${activeQuoteId}`).emit("driver:live:stopped", {
            driverId,
            quoteId: activeQuoteId,
            message: "Driver stopped sharing location",
            timestamp: new Date().toISOString(),
            event: "driver:live:stopped",
          });

          driverRideMap.delete(driverId);
          driverLocationCache.delete(driverId);

          socket.leave(`ride_${activeQuoteId}`);
          socket.leave(`driver_${driverId}`);
        }

        socket.emit("driver:live:stopped", {
          success: true,
          message: "Live tracking stopped",
          event: "driver:live:stopped",
        });
      } catch (error) {
        console.error("[LiveTracking] driver:live:stop error:", error);
        emitError(
          socket,
          "driver:live:error",
          "Failed to stop live tracking",
        );
      }
    });

    // ============================================================
    // CUSTOMER: START TRACKING
    // ============================================================
    socket.on("customer:track:start", async (data) => {
      try {
        const identity = getVerifiedIdentity(socket);

        if (!identity || identity.userType !== "customer") {
          emitError(
            socket,
            "customer:track:error",
            "Unauthorized: Verified customer login required",
          );
          return;
        }

        const userId = identity.userId;

        const bookingId = data?.bookingId;
        const quoteId = data?.quoteId;

        console.log("[LiveTracking] customer:track:start received:", {
          socketId: socket.id,
          bookingId,
          quoteId,
          userId,
        });

        if (!bookingId || typeof bookingId !== "string") {
          emitError(
            socket,
            "customer:track:error",
            SOCKET_ERROR_MESSAGES.BOOKING_ID_REQUIRED,
          );
          return;
        }

        if (!quoteId || typeof quoteId !== "string") {
          emitError(
            socket,
            "customer:track:error",
            SOCKET_ERROR_MESSAGES.QUOTE_ID_REQUIRED,
          );
          return;
        }

        const trackingData = await getRideLiveTracking({
          bookingId,
          quoteId,
          userId,
          includeCachedLocation: false,
        });

        const driverId = trackingData.driver.userId;
        const cachedLoc = driverLocationCache.get(driverId);

        if (cachedLoc) {
          trackingData.driver.cachedLocation = {
            latitude: cachedLoc.latitude,
            longitude: cachedLoc.longitude,
            heading: cachedLoc.heading ?? 0,
            speed: cachedLoc.speed ?? 0,
            timestamp: cachedLoc.timestamp,
          };
        }

        // Join the same quote room used by driver live updates.
        socket.join(`ride_${quoteId}`);
        socket.join(`user_${userId}`);

        // Clean up any previous tracking record for this socket.
        const previous = socketTrackingMap.get(socket.id);

        if (previous) {
          const previousSockets = rideTrackingRooms.get(previous.bookingId);
          previousSockets?.delete(socket.id);

          if (previousSockets?.size === 0) {
            rideTrackingRooms.delete(previous.bookingId);
          }

          socket.leave(`ride_${previous.quoteId}`);
          socket.leave(`user_${previous.userId}`);
        }

        if (!rideTrackingRooms.has(bookingId)) {
          rideTrackingRooms.set(bookingId, new Set());
        }

        rideTrackingRooms.get(bookingId)!.add(socket.id);

        socketTrackingMap.set(socket.id, {
          bookingId,
          quoteId,
          userId,
        });

        socket.emit("customer:track:success", {
          success: true,
          message: "Now tracking driver",
          data: trackingData,
          event: "customer:track:success",
        });

        if (cachedLoc) {
          socket.emit("driver:live:location", {
            driverId,
            quoteId,
            latitude: cachedLoc.latitude,
            longitude: cachedLoc.longitude,
            heading: cachedLoc.heading ?? 0,
            speed: cachedLoc.speed ?? 0,
            timestamp: cachedLoc.timestamp,
            fromCache: true,
            event: "driver:live:location",
          });
        }

        console.log(
          `✅ [LiveTracking] Customer ${userId} joined ride_${quoteId}`,
        );
      } catch (error) {
        console.error("[LiveTracking] customer:track:start error:", error);

        const errorKey =
          error instanceof Error ? error.message : "UNKNOWN_ERROR";

        emitError(
          socket,
          "customer:track:error",
          SOCKET_ERROR_MESSAGES[errorKey] ||
            (error instanceof Error
              ? error.message
              : "Failed to track driver"),
        );
      }
    });

    // ============================================================
    // CUSTOMER: STOP TRACKING
    // ============================================================
    socket.on("customer:track:stop", async (data) => {
      try {
        const identity = getVerifiedIdentity(socket);

        if (!identity || identity.userType !== "customer") {
          emitError(
            socket,
            "customer:track:error",
            "Unauthorized: Verified customer login required",
          );
          return;
        }

        const bookingId = data?.bookingId;

        if (!bookingId || typeof bookingId !== "string") {
          emitError(
            socket,
            "customer:track:error",
            SOCKET_ERROR_MESSAGES.BOOKING_ID_REQUIRED,
          );
          return;
        }

        const tracking = socketTrackingMap.get(socket.id);

        if (!tracking || tracking.bookingId !== bookingId) {
          emitError(
            socket,
            "customer:track:error",
            "This socket is not tracking the requested booking",
          );
          return;
        }

        socket.leave(`ride_${tracking.quoteId}`);
        socket.leave(`user_${tracking.userId}`);

        const sockets = rideTrackingRooms.get(bookingId);
        sockets?.delete(socket.id);

        if (sockets?.size === 0) {
          rideTrackingRooms.delete(bookingId);
        }

        socketTrackingMap.delete(socket.id);

        socket.emit("customer:track:stopped", {
          success: true,
          message: "Stopped tracking",
          event: "customer:track:stopped",
        });
      } catch (error) {
        console.error("[LiveTracking] customer:track:stop error:", error);
        emitError(
          socket,
          "customer:track:error",
          "Failed to stop tracking",
        );
      }
    });

    // ============================================================
    // DISCONNECT: CLEANUP
    // ============================================================
    socket.on("disconnect", () => {
      try {
        const tracking = socketTrackingMap.get(socket.id);

        if (tracking) {
          const sockets = rideTrackingRooms.get(tracking.bookingId);
          sockets?.delete(socket.id);

          if (sockets?.size === 0) {
            rideTrackingRooms.delete(tracking.bookingId);
          }

          socketTrackingMap.delete(socket.id);
        }

        const identity = getVerifiedIdentity(socket);

        if (
          identity &&
          identity.userType === "driver" &&
          identity.isCabDriver === true
        ) {
          const driverId = identity.userId;
          const activeQuoteId = driverRideMap.get(driverId);

          if (activeQuoteId) {
            driverRideMap.delete(driverId);
            driverLocationCache.delete(driverId);
          }
        }

        console.log(
          `🔌 [LiveTracking] Disconnect cleanup completed: ${socket.id}`,
        );
      } catch (error) {
        console.error("[LiveTracking] disconnect cleanup error:", error);
      }
    });

    // ============================================================
    // PING / PONG
    // ============================================================
    socket.on("ping", () => {
      socket.emit("pong");
    });

    console.log(
      `🔌 [LiveTracking] Event listeners registered: ${socket.id}`,
    );
  });
};

// ============================================================
// EXPORTED HELPERS
// ============================================================

export const getCachedDriverLocation = (driverId: string) => {
  return driverLocationCache.get(driverId) || null;
};

export const isDriverLiveTracking = (driverId: string) => {
  return driverRideMap.has(driverId);
};

export const cleanupLiveTracking = () => {
  rideTrackingRooms.clear();
  driverRideMap.clear();
  driverLocationCache.clear();
  socketTrackingMap.clear();

  console.log("🧹 [LiveTracking] All local tracking data cleaned up");
};
