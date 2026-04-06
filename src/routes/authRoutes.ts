import { Router } from 'express';
import { body } from 'express-validator';
import * as authController from '../controllers/authController';
import {
  authenticateJWT,
  authorizeObjectAccess,
  authorizeByRole,
  validateObjectId,
  validateRequestBody,
} from '../middlewares/auth';
import { handleValidationErrors } from '../middlewares/security';
import { IAuthRequest } from '../middlewares/auth';

const router = Router();

/**
 * ✅ POST /auth/register
 * 회원가입
 */
router.post(
  '/register',
  [
    body('username')
      .trim()
      .isLength({ min: 3 })
      .withMessage('Username must be at least 3 characters'),
    body('email')
      .isEmail()
      .withMessage('Invalid email format'),
    body('password')
      .isLength({ min: 6 })
      .withMessage('Password must be at least 6 characters'),
    body('confirmPassword')
      .custom((value, { req }) => value === req.body.password)
      .withMessage('Passwords do not match'),
  ],
  handleValidationErrors,
  authController.register
);

/**
 * ✅ POST /auth/login
 * 로그인
 */
router.post(
  '/login',
  [
    body('username')
      .trim()
      .notEmpty()
      .withMessage('Username is required'),
    body('password')
      .notEmpty()
      .withMessage('Password is required'),
  ],
  handleValidationErrors,
  authController.login
);

/**
 * ✅ GET /auth/users/:id
 * 사용자 정보 조회 (BOLA 방지)
 * - 인증된 사용자만 자신의 정보 조회 가능
 * - Admin은 모든 사용자 정보 조회 가능
 */
router.get(
  '/users/:id',
  authenticateJWT,
  validateObjectId,
  authorizeObjectAccess as any,
  authController.getProfile
);

/**
 * ✅ PUT /auth/users/:id
 * 사용자 정보 수정 (BOLA, BFLA 방지)
 */
router.put(
  '/users/:id',
  authenticateJWT,
  validateObjectId,
  authorizeObjectAccess as any,
  validateRequestBody(['username', 'email']),
  [
    body('username')
      .optional()
      .trim()
      .isLength({ min: 3 })
      .withMessage('Username must be at least 3 characters'),
    body('email')
      .optional()
      .isEmail()
      .withMessage('Invalid email format'),
  ],
  handleValidationErrors,
  authController.updateProfile
);

/**
 * ✅ DELETE /auth/users/:id
 * 사용자 삭제 (BOLA, BFLA 방지)
 */
router.delete(
  '/users/:id',
  authenticateJWT,
  validateObjectId,
  authorizeObjectAccess as any,
  authController.deleteUser
);

/**
 * ✅ GET /auth/users
 * 모든 사용자 조회 (Admin only - BFLA)
 */
router.get(
  '/users',
  authenticateJWT,
  authorizeByRole(['admin']),
  authController.getAllUsers
);

export default router;
