#!/bin/bash

# 🔐 보안 예제 - API 테스트 스크립트

API_URL="http://localhost:3000"
CSRF_TOKEN=""
AUTH_TOKEN=""
TEST_USER_ID=""

# 색상
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# 헬더 출력
print_header() {
    echo -e "\n${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}\n"
}

# 성공 메시지
print_success() {
    echo -e "${GREEN}✅ $1${NC}"
}

# 에러 메시지
print_error() {
    echo -e "${RED}❌ $1${NC}"
}

# 정보 메시지
print_info() {
    echo -e "${YELLOW}ℹ️  $1${NC}"
}

# 1. CSRF 토큰 받기
test_csrf_token() {
    print_header "1️⃣  CSRF 토큰 받기"

    response=$(curl -s "$API_URL/csrf-token")
    CSRF_TOKEN=$(echo "$response" | grep -o '"csrfToken":"[^"]*' | cut -d'"' -f4)

    if [ -n "$CSRF_TOKEN" ]; then
        print_success "CSRF 토큰을 받았습니다"
        print_info "Token: ${CSRF_TOKEN:0:20}..."
    else
        print_error "CSRF 토큰 받기 실패"
        exit 1
    fi
}

# 2. 회원가입
test_register() {
    print_header "2️⃣  회원가입 테스트"

    response=$(curl -s -X POST "$API_URL/api/auth/register" \
        -H "Content-Type: application/json" \
        -H "X-CSRF-Token: $CSRF_TOKEN" \
        -d '{
            "username": "testuser",
            "email": "test@example.com",
            "password": "password123",
            "confirmPassword": "password123"
        }')

    echo "$response" | jq '.'

    # 사용자 ID 추출
    TEST_USER_ID=$(echo "$response" | jq -r '.user.id // empty')

    if [ -n "$TEST_USER_ID" ]; then
        print_success "회원가입 성공"
        print_info "User ID: $TEST_USER_ID"
    else
        print_error "회원가입 실패"
        echo "Response: $response"
    fi
}

# 3. NoSQL Injection 테스트
test_nosql_injection() {
    print_header "3️⃣  NoSQL Injection 공격 시뮬레이션"

    print_info "MongoDB \$ne 연산자로 공격 시도..."

    response=$(curl -s -X POST "$API_URL/api/auth/login" \
        -H "Content-Type: application/json" \
        -H "X-CSRF-Token: $CSRF_TOKEN" \
        -d '{
            "username": {"$ne": null},
            "password": {"$ne": null}
        }')

    echo "$response" | jq '.'

    if echo "$response" | grep -q "Invalid input"; then
        print_success "✅ NoSQL Injection이 성공적으로 차단되었습니다"
    else
        print_error "NoSQL Injection이 차단되지 않았을 가능성이 있습니다"
    fi
}

# 4. 로그인 (정상)
test_login() {
    print_header "4️⃣  정상 로그인 테스트"

    response=$(curl -s -X POST "$API_URL/api/auth/login" \
        -H "Content-Type: application/json" \
        -H "X-CSRF-Token: $CSRF_TOKEN" \
        -d '{
            "username": "testuser",
            "password": "password123"
        }')

    echo "$response" | jq '.'

    AUTH_TOKEN=$(echo "$response" | jq -r '.token // empty')

    if [ -n "$AUTH_TOKEN" ]; then
        print_success "로그인 성공"
        print_info "Token: ${AUTH_TOKEN:0:20}..."
    else
        print_error "로그인 실패"
        echo "Response: $response"
    fi
}

# 5. CSRF 공격 시뮬레이션
test_csrf_attack() {
    print_header "5️⃣  CSRF 공격 시뮬레이션"

    print_info "CSRF 토큰 없이 POST 요청 시도..."

    response=$(curl -s -X POST "$API_URL/api/auth/register" \
        -H "Content-Type: application/json" \
        -d '{
            "username": "attacker",
            "email": "attacker@evil.com",
            "password": "password123",
            "confirmPassword": "password123"
        }')

    echo "$response" | jq '.'

    if echo "$response" | grep -q "CSRF"; then
        print_success "✅ CSRF 공격이 성공적으로 차단되었습니다"
    else
        print_error "CSRF 보호가 작동하지 않을 가능성이 있습니다"
    fi
}

# 6. BOLA 테스트
test_bola() {
    print_header "6️⃣  BOLA (Object Level Authorization) 테스트"

    if [ -z "$AUTH_TOKEN" ]; then
        print_error "로그인이 필요합니다"
        return
    fi

    # 잘못된 토큰으로 다른 사용자의 프로필 접근 시도
    print_info "인증 없이 사용자 프로필 접근 시도..."

    # 임의의 ObjectId 생성
    FAKE_USER_ID="507f1f77bcf86cd799439011"

    response=$(curl -s "$API_URL/api/auth/users/$FAKE_USER_ID" \
        -H "Authorization: Bearer invalid_token")

    echo "$response" | jq '.'

    if echo "$response" | grep -q "Unauthorized"; then
        print_success "✅ 인증 없는 접근이 성공적으로 차단되었습니다"
    fi
}

# 7. BFLA 테스트
test_bfla() {
    print_header "7️⃣  BFLA (Function Level Authorization) 테스트"

    if [ -z "$AUTH_TOKEN" ]; then
        print_error "로그인이 필요합니다"
        return
    fi

    if [ -z "$TEST_USER_ID" ]; then
        print_error "사용자 ID를 알 수 없습니다"
        return
    fi

    print_info "일반 사용자가 role을 변경하려고 시도..."

    response=$(curl -s -X PUT "$API_URL/api/auth/users/$TEST_USER_ID" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -H "X-CSRF-Token: $CSRF_TOKEN" \
        -d '{
            "username": "testuser",
            "email": "test@example.com",
            "role": "admin"
        }')

    echo "$response" | jq '.'

    if echo "$response" | grep -q "Invalid fields\|admin"; then
        print_success "✅ 권한 상승 시도가 성공적으로 차단되었습니다"
    else
        print_error "권한 상승 보호가 작동하지 않을 가능성이 있습니다"
    fi
}

# 8. 정상 프로필 수정
test_update_profile() {
    print_header "8️⃣  정상 프로필 수정 테스트"

    if [ -z "$AUTH_TOKEN" ]; then
        print_error "로그인이 필요합니다"
        return
    fi

    if [ -z "$TEST_USER_ID" ]; then
        print_error "사용자 ID를 알 수 없습니다"
        return
    fi

    response=$(curl -s -X PUT "$API_URL/api/auth/users/$TEST_USER_ID" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -H "X-CSRF-Token: $CSRF_TOKEN" \
        -d '{
            "username": "testuser_updated",
            "email": "updated@example.com"
        }')

    echo "$response" | jq '.'

    if echo "$response" | grep -q "updated successfully"; then
        print_success "프로필이 성공적으로 수정되었습니다"
    fi
}

# 메인 실행
main() {
    print_header "🔐 보안 예제 API 테스트 시작"

    print_info "API URL: $API_URL"
    print_info "MongoDB가 실행 중인지 확인하세요"

    # 1. 헬스 체크
    print_info "헬스 체크 중..."
    health=$(curl -s "$API_URL/health")
    if echo "$health" | grep -q "ok"; then
        print_success "서버가 실행 중입니다"
    else
        print_error "서버에 연결할 수 없습니다"
        print_info "npm run dev 명령으로 서버를 시작하세요"
        exit 1
    fi

    # 테스트 실행
    test_csrf_token
    test_register
    test_nosql_injection
    test_login
    test_csrf_attack
    test_bola
    test_bfla
    test_update_profile

    print_header "🎉 모든 테스트가 완료되었습니다"
}

main
