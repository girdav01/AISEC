"""Authentication and authorization management."""

from datetime import datetime, timedelta
from typing import Optional, Dict, Any
import secrets
import hashlib
import logging
from jose import JWTError, jwt
from passlib.context import CryptContext

logger = logging.getLogger(__name__)


class AuthManager:
    """
    Authentication and authorization manager.

    Supports:
    - JWT tokens
    - OAuth 2.1
    - API keys
    - Password hashing
    - Session management
    - MFA (extensible)
    """

    def __init__(
        self,
        secret_key: Optional[str] = None,
        algorithm: str = "HS256",
        access_token_expire_minutes: int = 60,
        refresh_token_expire_days: int = 30
    ):
        """
        Initialize auth manager.

        Args:
            secret_key: Secret key for JWT signing
            algorithm: JWT algorithm
            access_token_expire_minutes: Access token expiry time
            refresh_token_expire_days: Refresh token expiry time
        """
        self.secret_key = secret_key or secrets.token_urlsafe(32)
        self.algorithm = algorithm
        self.access_token_expire_minutes = access_token_expire_minutes
        self.refresh_token_expire_days = refresh_token_expire_days

        # Password hashing
        self.pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

        # API key storage (in production, use a database)
        self._api_keys: Dict[str, Dict[str, Any]] = {}

        # Session storage
        self._sessions: Dict[str, Dict[str, Any]] = {}

    def hash_password(self, password: str) -> str:
        """Hash a password."""
        return self.pwd_context.hash(password)

    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verify a password against its hash."""
        return self.pwd_context.verify(plain_password, hashed_password)

    def create_access_token(
        self,
        data: Dict[str, Any],
        expires_delta: Optional[timedelta] = None
    ) -> str:
        """
        Create a JWT access token.

        Args:
            data: Data to encode in token
            expires_delta: Custom expiration time

        Returns:
            JWT token string
        """
        to_encode = data.copy()

        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=self.access_token_expire_minutes)

        to_encode.update({
            "exp": expire,
            "iat": datetime.utcnow(),
            "type": "access"
        })

        encoded_jwt = jwt.encode(to_encode, self.secret_key, algorithm=self.algorithm)
        return encoded_jwt

    def create_refresh_token(self, data: Dict[str, Any]) -> str:
        """
        Create a JWT refresh token.

        Args:
            data: Data to encode in token

        Returns:
            JWT refresh token string
        """
        to_encode = data.copy()
        expire = datetime.utcnow() + timedelta(days=self.refresh_token_expire_days)

        to_encode.update({
            "exp": expire,
            "iat": datetime.utcnow(),
            "type": "refresh"
        })

        encoded_jwt = jwt.encode(to_encode, self.secret_key, algorithm=self.algorithm)
        return encoded_jwt

    def verify_token(self, token: str, token_type: str = "access") -> Optional[Dict[str, Any]]:
        """
        Verify and decode a JWT token.

        Args:
            token: JWT token
            token_type: Expected token type (access or refresh)

        Returns:
            Decoded token data or None if invalid
        """
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=[self.algorithm])

            # Verify token type
            if payload.get("type") != token_type:
                logger.warning(f"Token type mismatch: expected {token_type}, got {payload.get('type')}")
                return None

            return payload

        except JWTError as e:
            logger.error(f"JWT verification failed: {e}")
            return None

    def generate_api_key(self, user_id: str, name: str = "default") -> str:
        """
        Generate a new API key.

        Args:
            user_id: User identifier
            name: API key name

        Returns:
            API key string
        """
        api_key = f"sk_{secrets.token_urlsafe(32)}"

        # Hash the API key for storage
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()

        self._api_keys[key_hash] = {
            "user_id": user_id,
            "name": name,
            "created_at": datetime.utcnow(),
            "last_used": None,
            "active": True
        }

        logger.info(f"Generated API key for user {user_id}")
        return api_key

    def verify_api_key(self, api_key: str) -> Optional[Dict[str, Any]]:
        """
        Verify an API key.

        Args:
            api_key: API key to verify

        Returns:
            API key metadata or None if invalid
        """
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()

        if key_hash in self._api_keys:
            key_data = self._api_keys[key_hash]

            if key_data.get("active"):
                # Update last used timestamp
                key_data["last_used"] = datetime.utcnow()
                return key_data

        logger.warning("Invalid API key attempt")
        return None

    def revoke_api_key(self, api_key: str) -> bool:
        """
        Revoke an API key.

        Args:
            api_key: API key to revoke

        Returns:
            True if revoked, False if not found
        """
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()

        if key_hash in self._api_keys:
            self._api_keys[key_hash]["active"] = False
            logger.info(f"Revoked API key")
            return True

        return False

    def create_session(self, user_id: str, metadata: Optional[Dict] = None) -> str:
        """
        Create a new session.

        Args:
            user_id: User identifier
            metadata: Additional session metadata

        Returns:
            Session ID
        """
        session_id = secrets.token_urlsafe(32)

        self._sessions[session_id] = {
            "user_id": user_id,
            "created_at": datetime.utcnow(),
            "last_activity": datetime.utcnow(),
            "metadata": metadata or {},
            "active": True
        }

        logger.info(f"Created session for user {user_id}")
        return session_id

    def verify_session(self, session_id: str, timeout_minutes: int = 30) -> Optional[Dict[str, Any]]:
        """
        Verify a session.

        Args:
            session_id: Session identifier
            timeout_minutes: Session timeout in minutes

        Returns:
            Session data or None if invalid/expired
        """
        if session_id not in self._sessions:
            return None

        session = self._sessions[session_id]

        if not session.get("active"):
            return None

        # Check timeout
        last_activity = session.get("last_activity")
        if datetime.utcnow() - last_activity > timedelta(minutes=timeout_minutes):
            session["active"] = False
            logger.warning(f"Session {session_id} timed out")
            return None

        # Update last activity
        session["last_activity"] = datetime.utcnow()
        return session

    def end_session(self, session_id: str) -> bool:
        """
        End a session.

        Args:
            session_id: Session identifier

        Returns:
            True if ended, False if not found
        """
        if session_id in self._sessions:
            self._sessions[session_id]["active"] = False
            logger.info(f"Ended session {session_id}")
            return True

        return False

    def validate_password_strength(self, password: str, min_length: int = 12) -> tuple[bool, list[str]]:
        """
        Validate password strength.

        Args:
            password: Password to validate
            min_length: Minimum password length

        Returns:
            Tuple of (is_valid, list of issues)
        """
        issues = []

        if len(password) < min_length:
            issues.append(f"Password must be at least {min_length} characters")

        if not any(c.isupper() for c in password):
            issues.append("Password must contain at least one uppercase letter")

        if not any(c.islower() for c in password):
            issues.append("Password must contain at least one lowercase letter")

        if not any(c.isdigit() for c in password):
            issues.append("Password must contain at least one digit")

        if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            issues.append("Password must contain at least one special character")

        is_valid = len(issues) == 0
        return is_valid, issues
