// src/socket/tizzyos/cab/rideSocket.ts

import { Server, Socket } from "socket.io";

/**
 * Canonical server-side socket identity.
 *
 * Established ONCE during `authenticate` after:
 *   - JWT verification (via Quton Connect verifier)
 *   - User lookup in Quton Connect MongoDB
 *   - Account status / connectVerified / termsAccepted checks
 *   - apps[].app === "TIZZYOS" && apps[].roles.includes("CAB") check
 *
 * Never populated from client-supplied identity.
 */
export interface SocketIdentity {
  userId: string;
  userType: "driver" | "customer";
  isCabDriver: boolean;
  authenticatedAt: number;
}

/**
 * Room naming convention (canonical, do NOT change):
 *   driver-${userId}     (hyphen)
 *   customer-${userId}   (hyphen)
 */
export class RideSocketService {
  private static instance: RideSocketService;

  private io: Server | null = null;

  private customerSockets: Map<string, string> = new Map();
  private driverSockets: Map<string, string> = new Map();

  /** Kept for backward compatibility: socketId → userId */
  private socketRooms: Map<string, string> = new Map();

  /** Authoritative per-socket identity. */
  private identities: Map<string, SocketIdentity> = new Map();

  private constructor() {}

  static getInstance(): RideSocketService {
    if (!RideSocketService.instance) {
      RideSocketService.instance = new RideSocketService();
    }
    return RideSocketService.instance;
  }

  initialize(io: Server): void {
    if (this.io === io) return;
    this.io = io;
    console.log("[RideSocketService] Socket.IO initialized");
  }

  // ------------------------------------------------------------------
  // IDENTITY MANAGEMENT (called ONLY from handlers.ts after DB checks)
  // ------------------------------------------------------------------

  setSocketIdentity(socket: Socket, identity: SocketIdentity): void {
    // Remove any prior identity for this socket first.
    this.removeSocketIdentity(socket.id);

    this.identities.set(socket.id, identity);
    this.socketRooms.set(socket.id, identity.userId);

    if (identity.userType === "driver") {
      this.driverSockets.set(identity.userId, socket.id);
      socket.join(`driver-${identity.userId}`);
    } else {
      this.customerSockets.set(identity.userId, socket.id);
      socket.join(`customer-${identity.userId}`);
    }

    console.log("[RideSocketService] Identity set", {
      socketId: socket.id,
      userId: identity.userId,
      userType: identity.userType,
      isCabDriver: identity.isCabDriver,
    });
  }

  getSocketIdentity(socketId: string): SocketIdentity | undefined {
    return this.identities.get(socketId);
  }

  private removeSocketIdentity(socketId: string): void {
    const identity = this.identities.get(socketId);
    if (identity) {
      if (identity.userType === "driver") {
        if (this.driverSockets.get(identity.userId) === socketId) {
          this.driverSockets.delete(identity.userId);
        }
      } else {
        if (this.customerSockets.get(identity.userId) === socketId) {
          this.customerSockets.delete(identity.userId);
        }
      }
    }
    this.identities.delete(socketId);
    this.socketRooms.delete(socketId);
  }

  handleDisconnect(socket: Socket): void {
    const identity = this.identities.get(socket.id);
    this.removeSocketIdentity(socket.id);
    if (identity) {
      console.log("[RideSocketService] User disconnected", {
        socketId: socket.id,
        userId: identity.userId,
      });
    }
  }

  // ------------------------------------------------------------------
  // EMIT HELPERS (unchanged behaviour)
  // ------------------------------------------------------------------

  emitToCustomer(customerId: string, event: string, data: any): boolean {
    if (!this.io) return false;
    const socketId = this.customerSockets.get(customerId);
    if (!socketId) return false;
    this.io.to(socketId).emit(event, data);
    return true;
  }

  emitToDriver(
    driverId: string,
    event: string,
    data: any,
    socketId?: string,
  ): boolean {
    if (!this.io) return false;
    const targetSocketId = socketId || this.driverSockets.get(driverId);
    if (!targetSocketId) return false;
    this.io.to(targetSocketId).emit(event, data);
    return true;
  }

  emitLiveLocation(
    customerId: string,
    bookingId: string,
    location: any,
  ): boolean {
    return this.emitToCustomer(customerId, "ride-live-location", {
      bookingId,
      location,
      timestamp: new Date().toISOString(),
    });
  }

  emitToRoom(room: string, event: string, data: any): boolean {
    if (!this.io) return false;
    this.io.to(room).emit(event, data);
    return true;
  }

  broadcastToAll(event: string, data: any): boolean {
    if (!this.io) return false;
    this.io.emit(event, data);
    return true;
  }

  getCustomerSocketId(customerId: string): string | undefined {
    return this.customerSockets.get(customerId);
  }

  getDriverSocketId(driverId: string): string | undefined {
    return this.driverSockets.get(driverId);
  }

  isCustomerOnline(customerId: string): boolean {
    return this.customerSockets.has(customerId);
  }

  isDriverOnline(driverId: string): boolean {
    return this.driverSockets.has(driverId);
  }

  getOnlineCustomers(): string[] {
    return Array.from(this.customerSockets.keys());
  }

  getOnlineDrivers(): string[] {
    return Array.from(this.driverSockets.keys());
  }

  getTotalConnections(): number {
    return this.identities.size;
  }

  disconnectUser(userId: string): void {
    const socketId =
      this.customerSockets.get(userId) || this.driverSockets.get(userId);
    if (socketId) {
      this.io?.to(socketId).disconnectSockets();
    }
  }

  clearAllConnections(): void {
    this.customerSockets.clear();
    this.driverSockets.clear();
    this.socketRooms.clear();
    this.identities.clear();
  }
}