export class ApiResponse<T = unknown> {
  public readonly success: boolean;
  public readonly message: string;
  public readonly data?: T;

  constructor(statusCode: number, message: string, data?: T) {
    this.success = statusCode >= 200 && statusCode < 300;
    this.message = message;
    if (data !== undefined) {
      this.data = data;
    }
  }

  static success<T>(message: string, data?: T, statusCode = 200): ApiResponse<T> {
    return new ApiResponse(statusCode, message, data);
  }

  static error(message: string, statusCode = 400): ApiResponse {
    return new ApiResponse(statusCode, message);
  }
}