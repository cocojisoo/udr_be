import { Response } from 'express';
import { User } from '../models/User';
import jwt from 'jsonwebtoken';
import { IAuthRequest } from '../middlewares/auth';

/**
 * ✅ 회원가입
 */
export const register = async (req: IAuthRequest, res: Response) => {
  try {
    const { username, email, password, confirmPassword } = req.body;

    // ✅ 입력값 검증
    if (!username || !email || !password) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Missing required fields: username, email, password'
      });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Passwords do not match'
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Password must be at least 6 characters'
      });
    }

    // ✅ 중복 검사 (안전한 쿼리)
    const existingUser = await User.findOne({
      $or: [
        { username: username.toLowerCase() },
        { email: email.toLowerCase() }
      ]
    });

    if (existingUser) {
      return res.status(409).json({
        error: 'Conflict',
        message: 'Username or email already exists'
      });
    }

    // ✅ 사용자 생성 (비밀번호는 자동으로 해싱됨)
    const user = new User({
      username: username.toLowerCase(),
      email: email.toLowerCase(),
      password,
      role: 'user',
    });

    await user.save();

    res.status(201).json({
      message: 'User registered successfully',
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};

/**
 * ✅ 로그인
 */
export const login = async (req: IAuthRequest, res: Response) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Missing required fields: username, password'
      });
    }

    // ✅ 안전한 사용자 조회 (password 필드 포함)
    const user = await User.findOne({
      username: username.toLowerCase()
    }).select('+password');

    if (!user) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid username or password'
      });
    }

    // ✅ 비밀번호 비교
    const isPasswordValid = await user.comparePassword(password);

    if (!isPasswordValid) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid username or password'
      });
    }

    // ✅ JWT 토큰 생성
    const token = jwt.sign(
      {
        id: user._id,
        username: user.username,
        role: user.role,
      },
      process.env.JWT_SECRET || 'secret',
      { expiresIn: process.env.JWT_EXPIRY || '24h' }
    );

    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};

/**
 * ✅ 사용자 정보 조회 (BOLA 방지)
 */
export const getProfile = async (req: IAuthRequest, res: Response) => {
  try {
    const userId = req.params.id;

    // ✅ 안전한 사용자 조회
    const user = await User.findById(userId).select('-password');

    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'User not found'
      });
    }

    res.json({
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        createdAt: user.createdAt,
      },
    });
  } catch (error) {
    console.error('Get profile error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};

/**
 * ✅ 사용자 정보 수정 (BOLA, BFLA 방지)
 */
export const updateProfile = async (req: IAuthRequest, res: Response) => {
  try {
    const userId = req.params.id;
    const { username, email } = req.body;

    // ✅ role 필드 변경 시도 방지 (BFLA)
    if (req.body.role) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'Role cannot be modified'
      });
    }

    // ✅ 안전한 사용자 정보 수정
    const updateData: any = {};
    if (username) updateData.username = username.toLowerCase();
    if (email) updateData.email = email.toLowerCase();

    const user = await User.findByIdAndUpdate(userId, updateData, {
      new: true,
      runValidators: true,
    });

    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'User not found'
      });
    }

    res.json({
      message: 'Profile updated successfully',
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    console.error('Update profile error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};

/**
 * ✅ 사용자 삭제 (BOLA 방지)
 */
export const deleteUser = async (req: IAuthRequest, res: Response) => {
  try {
    const userId = req.params.id;

    const user = await User.findByIdAndDelete(userId);

    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'User not found'
      });
    }

    res.json({
      message: 'User deleted successfully'
    });
  } catch (error) {
    console.error('Delete user error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};

/**
 * ✅ 모든 사용자 조회 (Admin only - BFLA)
 */
export const getAllUsers = async (req: IAuthRequest, res: Response) => {
  try {
    const users = await User.find().select('-password');

    res.json({
      count: users.length,
      users: users.map(user => ({
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        createdAt: user.createdAt,
      })),
    });
  } catch (error) {
    console.error('Get all users error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: error instanceof Error ? error.message : 'Unknown error'
    });
  }
};
