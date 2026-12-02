import type { Request, Response } from 'express';
import { ApiResponse } from '../../utils/apiResponse.js';
import {
  listNodes,
  getNodeById,
  preProvisionNode,
  updateNodeLifecycle,
  decommissionNode,
} from './node.service.js';
import type {
  ListNodesQueryInput,
  CreateNodeBodyInput,
  UpdateNodeLifecycleBodyInput,
} from './node.validator.js';
import { NodeLifecycleStatus, NodeConnectivityStatus } from './node.types.js';

export const listNodesHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const query = req.query as unknown as ListNodesQueryInput;

  const result = await listNodes({
    page: Number(query.page) || 1,
    limit: Number(query.limit) || 10,
    lifecycleStatus: query.lifecycleStatus as NodeLifecycleStatus | undefined,
    connectivityStatus: query.connectivityStatus as NodeConnectivityStatus | undefined,
    search: query.search,
  });

  res.status(200).json(ApiResponse.success('Nodes retrieved successfully', result));
};

export const getNodeByIdHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const node = await getNodeById(id);

  res.status(200).json(ApiResponse.success('Node retrieved successfully', node));
};

export const preProvisionNodeHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const body = req.body as CreateNodeBodyInput;
  const adminUserId = (req as any).user?.id || (req as any).user?.userId || '';

  const node = await preProvisionNode({
    nodeId: body.nodeId,
    hostname: body.hostname,
    name: body.name,
    ipAddress: body.ipAddress,
    tags: body.tags,
    adminUserId,
  });

  res
    .status(201)
    .json(ApiResponse.success('Node pre-provisioned successfully', node, 201));
};

export const updateNodeLifecycleHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const body = req.body as UpdateNodeLifecycleBodyInput;
  const adminUserId = (req as any).user?.id || (req as any).user?.userId || '';

  const node = await updateNodeLifecycle(id, {
    targetStatus: body.lifecycleStatus,
    reason: body.reason,
    adminUserId,
  });

  res
    .status(200)
    .json(ApiResponse.success('Node lifecycle updated successfully', node));
};

export const decommissionNodeHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const adminUserId = (req as any).user?.id || (req as any).user?.userId || '';

  const node = await decommissionNode(id, adminUserId);

  res
    .status(200)
    .json(ApiResponse.success('Node decommissioned successfully', node));
};
