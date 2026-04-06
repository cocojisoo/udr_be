import { Request, Response, NextFunction } from 'express';
import { validationResult } from 'express-validator';
import crypto from 'crypto';

/**
 * ✅ NoSQL Injection 방지
 * 사용자 입력에서 MongoDB 연산자($gt, $lt, $regex 등)가 포함되지 않도록 검사
 */
export const sanitizeNoSQLi = (req: Request, res: Response, next: NextFunction) => {
  const sanitize = (value: any): any => {
    if (typeof value === 'string') {
      // MongoDB 연산자 패턴 검사
      if (/^\$/.test(value) || /[{}$]/.test(value)) {
        throw new Error('Invalid input detected');
      }
      return value;
    }
    if (typeof value === 'object' && value !== null) {
      // 재귀적으로 모든 객체 키 검사
      for (let key in value) {
        if (key.startsWith('$')) {
          throw new Error('Invalid input detected');
        }
        value[key] = sanitize(value[key]);
      }
    }
    return value;
  };

  try {
    // body, query, params 모두 검사
    if (req.body) req.body = sanitize(req.body);
    if (req.query) req.query = sanitize(req.query);
    if (req.params) req.params = sanitize(req.params);
    next();
  } catch (error) {
    res.status(400).json({
      error: 'Invalid input detected',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};

/**
 * ✅ CSRF (Cross-Site Request Forgery) 방지
 * - CSRF 토큰 생성 및 검증
 */
export const csrfProtection = {
  // CSRF 토큰 생성
  generateToken: (req: Request): string => {
    const token = crypto.randomBytes(32).toString('hex');
    req.session = req.session || {};
    req.session.csrfToken = token;
    return token;
  },

  // CSRF 토큰 검증 (POST, PUT, DELETE 요청에만 적용)
  verifyToken: (req: Request, res: Response, next: NextFunction) => {
    // GET 요청은 검증하지 않음
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      return next();
    }

    const token = req.headers['x-csrf-token'] as string || req.body?.csrfToken;

    // 세션에 토큰이 없으면 생성
    if (!req.session) {
      req.session = {};
    }

    if (!req.session.csrfToken) {
      req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    }

    // 토큰 검증
    if (!token || token !== req.session.csrfToken) {
      return res.status(403).json({
        error: 'CSRF validation failed',
        message: 'Invalid or missing CSRF token'
      });
    }

    next();
  },
};

/**
 * ✅ 입력 검증 에러 처리
 */
export const handleValidationErrors = (req: Request, res: Response, next: NextFunction) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({
      error: 'Validation failed',
      details: errors.array().map(err => ({
        field: err.type === 'field' ? err.path : 'unknown',
        message: err.msg,
      })),
    });
  }
  next();
};

/**
 * ✅ SSRF (Server-Side Request Forgery) 방지
 * 사용자가 제공한 URL에 대해 안전성 검사
 */
export const preventSSRF = (url: string): boolean => {
  try {
    const parsedUrl = new URL(url);

    // 허용할 프로토콜
    const allowedProtocols = ['http:', 'https:'];
    if (!allowedProtocols.includes(parsedUrl.protocol)) {
      return false;
    }

    // 내부 IP 또는 localhost 차단
    const blockedHosts = [
      'localhost',
      '127.0.0.1',
      '0.0.0.0',
      '169.254.169.254', // AWS Metadata
      /^192\.168\./,
      /^10\./,
      /^172\.(1[6-9]|2[0-9]|3[01])\./,
    ];

    for (const blocked of blockedHosts) {
      if (typeof blocked === 'string') {
        if (parsedUrl.hostname === blocked) return false;
      } else if (blocked.test(parsedUrl.hostname)) {
        return false;
      }
    }

    return true;
  } catch (error) {
    return false;
  }
};

/**
 * ✅ Rate Limiting 및 DDoS 방지
 * (express-rate-limit은 app.ts에서 적용)
 */
export const validateRateLimit = (req: Request): boolean => {
  // 시간당 요청 수 제한 (기본적인 예제)
  const now = Date.now();
  const oneHourAgo = now - 3600000;

  if (!req.session) {
    req.session = {};
  }

  if (!req.session.requestTimes) {
    req.session.requestTimes = [];
  }

  // 1시간이 지난 요청 제거
  req.session.requestTimes = req.session.requestTimes.filter(
    (time: number) => time > oneHourAgo
  );

  // 시간당 요청 수 제한 (예: 100개)
  if (req.session.requestTimes.length >= 100) {
    return false;
  }

  req.session.requestTimes.push(now);
  return true;
};
