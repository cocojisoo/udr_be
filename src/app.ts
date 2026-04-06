import express, { Request, Response } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import hpp from 'hpp';
import dotenv from 'dotenv';
import { connectDB } from './config/db';
import authRoutes from './routes/authRoutes';
import { sanitizeNoSQLi, csrfProtection } from './middlewares/security';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// ✅ 데이터베이스 연결
connectDB();

// ============================================
// ✅ 보안 미들웨어
// ============================================

// 1. ✅ Helmet: HTTP 헤더 보안
app.use(helmet());

// 2. ✅ CORS: 크로스 오리진 요청 제어
app.use(cors({
  origin: process.env.CORS_ORIGIN || 'http://localhost:3000',
  credentials: true,
}));

// 3. ✅ Rate Limiting: DDoS 공격 방지
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15분
  max: 100, // 최대 100개 요청
  message: 'Too many requests from this IP, please try again later',
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

// 4. ✅ HPP (HTTP Parameter Pollution) 방지
app.use(hpp());

// ============================================
// ✅ 요청 파싱 미들웨어
// ============================================

// 세션 시뮬레이션 (프로덕션에서는 express-session 사용 권장)
app.use((req: Request, res: Response, next) => {
  req.session = req.session || {};
  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ============================================
// ✅ 커스텀 보안 미들웨어
// ============================================

// 5. ✅ NoSQL Injection 방지
app.use(sanitizeNoSQLi);

// 6. ✅ CSRF 토큰 생성 (GET 요청)
app.get('/csrf-token', (req: Request, res: Response) => {
  const token = csrfProtection.generateToken(req);
  res.json({
    csrfToken: token,
    message: 'CSRF token generated'
  });
});

// 7. ✅ CSRF 토큰 검증 (POST, PUT, DELETE 요청)
app.use('/api', csrfProtection.verifyToken);

// ============================================
// ✅ API 라우터
// ============================================

app.use('/api/auth', authRoutes);

// ============================================
// ✅ 헬스 체크
// ============================================

app.get('/health', (req: Request, res: Response) => {
  res.json({
    status: 'ok',
    message: 'Security examples API is running',
    timestamp: new Date().toISOString(),
  });
});

// ============================================
// ✅ 에러 처리
// ============================================

app.use((req: Request, res: Response) => {
  res.status(404).json({
    error: 'Not Found',
    message: 'The requested resource was not found',
    path: req.path,
  });
});

app.use((error: any, req: Request, res: Response, next: any) => {
  console.error('Error:', error);
  res.status(500).json({
    error: 'Internal Server Error',
    message: error.message || 'An unexpected error occurred',
  });
});

// ============================================
// ✅ 서버 시작
// ============================================

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`🚀 Security Examples API running on http://localhost:${PORT}`);
    console.log(`📚 Docs:`);
    console.log(`   - Health: GET http://localhost:${PORT}/health`);
    console.log(`   - CSRF Token: GET http://localhost:${PORT}/csrf-token`);
    console.log(`   - Register: POST http://localhost:${PORT}/api/auth/register`);
    console.log(`   - Login: POST http://localhost:${PORT}/api/auth/login`);
    console.log(`   - Get Profile: GET http://localhost:${PORT}/api/auth/users/:id`);
    console.log(`   - Update Profile: PUT http://localhost:${PORT}/api/auth/users/:id`);
    console.log(`   - Delete User: DELETE http://localhost:${PORT}/api/auth/users/:id`);
    console.log(`   - Get All Users: GET http://localhost:${PORT}/api/auth/users (Admin only)`);
  });
}

export default app;


//123131221112312312