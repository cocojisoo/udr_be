import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';

export interface IAuthRequest extends Request {
  user?: {
    id: string;
    username: string;
    role: 'user' | 'admin';
  };
}

/**
 * ✅ JWT 검증 (인증)
 */
export const authenticateJWT = (req: IAuthRequest, res: Response, next: NextFunction) => {
  const token = req.headers.authorization?.split(' ')[1]; // "Bearer token"

  if (!token) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Missing authentication token'
    });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'secret') as any;
    req.user = {
      id: decoded.id,
      username: decoded.username,
      role: decoded.role,
    };
    next();
  } catch (error) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Invalid or expired token'
    });
  }
};

/**
 * ✅ BOLA (Broken Object Level Authorization) 방지
 * - 사용자가 자신의 리소스만 접근 가능하도록 검증
 * - 요청한 사용자의 ID와 리소스에 접근하려는 사용자의 ID를 비교
 */
export const authorizeObjectAccess = (req: IAuthRequest, res: Response, next: NextFunction) => {
  const requestedUserId = req.params.id;

  if (!req.user) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'User not authenticated'
    });
  }

  // ✅ BOLA 방지: admin이거나 자신의 리소스에만 접근 가능
  if (req.user.role !== 'admin' && req.user.id !== requestedUserId) {
    return res.status(403).json({
      error: 'Forbidden',
      message: 'You do not have permission to access this resource'
    });
  }

  next();
};

/**
 * ✅ BFLA (Broken Function Level Authorization) 방지
 * - 역할(role)에 따른 기능별 접근 제어
 */
export const authorizeByRole = (allowedRoles: string[]) => {
  return (req: IAuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'User not authenticated'
      });
    }

    // ✅ BFLA 방지: 허용된 역할만 접근 가능
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Forbidden',
        message: `This action requires one of these roles: ${allowedRoles.join(', ')}`
      });
    }

    next();
  };
};

/**
 * ✅ 요청 ID 검증 (BOLA 추가 방지)
 * - MongoDB ObjectId 형식 검증
 */
export const validateObjectId = (req: Request, res: Response, next: NextFunction) => {
  const { id } = req.params;

  if (!id || !/^[0-9a-fA-F]{24}$/.test(id)) {
    return res.status(400).json({
      error: 'Bad Request',
      message: 'Invalid user ID format'
    });
  }

  next();
};

/**
 * ✅ 요청 속성 검증 (BFLA 추가 방지)
 * - 허용되지 않은 필드 변경 방지
 */
export const validateRequestBody = (allowedFields: string[]) => {
  return (req: Request, res: Response, next: NextFunction) => {
    const requestedFields = Object.keys(req.body || {});
    const invalidFields = requestedFields.filter(field => !allowedFields.includes(field));

    if (invalidFields.length > 0) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Invalid fields: ${invalidFields.join(', ')}`
      });
    }

    next();
  };
};
