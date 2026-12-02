import type { Request, Response } from 'express';
import { ApiResponse } from '../../utils/apiResponse.js';
import {
  listUsers,
  getUserById,
  createUser,
  updateUserRole,
  updateUserStatus,
} from './user.service.js';
import type {
  ListUsersQueryInput,
  CreateUserBodyInput,
  UpdateUserRoleBodyInput,
  UpdateUserStatusBodyInput,
} from './user.validation.js';

export const listUsersHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const query = req.query as unknown as ListUsersQueryInput;
  const result = await listUsers({
    page: Number(query.page) || 1,
    limit: Number(query.limit) || 10,
  });

  res.status(200).json(ApiResponse.success('Users retrieved successfully', result));
};

export const getUserByIdHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const user = await getUserById(id);

  res.status(200).json(ApiResponse.success('User retrieved successfully', user));
};

export const createUserHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const body = req.body as CreateUserBodyInput;
  const user = await createUser({
    email: body.email,
    password: body.password,
    role: body.role,
  });

  res
    .status(201)
    .json(ApiResponse.success('User created successfully', user, 201));
};

export const updateUserRoleHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const body = req.body as UpdateUserRoleBodyInput;
  const requestingAdminId = req.user?.userId || '';

  const user = await updateUserRole({
    targetUserId: id,
    newRole: body.role,
    requestingAdminId,
  });

  res.status(200).json(ApiResponse.success('User role updated successfully', user));
};

export const updateUserStatusHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const body = req.body as UpdateUserStatusBodyInput;
  const requestingAdminId = req.user?.userId || '';

  const user = await updateUserStatus({
    targetUserId: id,
    isActive: body.isActive,
    requestingAdminId,
  });

  const actionMsg = body.isActive
    ? 'User activated successfully'
    : 'User deactivated successfully';

  res.status(200).json(ApiResponse.success(actionMsg, user));
};
