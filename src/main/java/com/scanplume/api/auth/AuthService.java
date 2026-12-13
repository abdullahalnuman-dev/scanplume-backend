package com.scanplume.api.auth;

import com.scanplume.api.common.ApiException;
import com.scanplume.api.common.AppProperties;
import com.scanplume.api.common.Hashing;
import com.scanplume.api.common.SecurityConfig;
import com.scanplume.api.user.User;
import com.scanplume.api.user.UserRepository;
import com.scanplume.api.user.UserView;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Expected failures must not roll back: token revocation and attempt counts have to be saved even when we throw. */
@Service
@Transactional(noRollbackFor = ApiException.class)
public class AuthService {
    public record Session(String accessToken, String refreshToken, long expiresInSeconds, UserView user) {}

    private static final int MAX_RESET_ATTEMPTS = 5;

    private final UserRepository users;
    private final RefreshTokenRepository tokens;
    private final PasswordResetRepository resets;
    private final PasswordEncoder passwords;
    private final JwtEncoder jwt;
    private final GoogleIdentity google;
    private final ResetMailer mailer;
    private final AppProperties props;
    private final String dummyHash;

    AuthService(UserRepository users, RefreshTokenRepository tokens, PasswordResetRepository resets, PasswordEncoder passwords,
                JwtEncoder jwt, GoogleIdentity google, ResetMailer mailer, AppProperties props) {
        this.users = users;
        this.tokens = tokens;
        this.resets = resets;
        this.passwords = passwords;
        this.jwt = jwt;
        this.google = google;
        this.mailer = mailer;
        this.props = props;
        this.dummyHash = passwords.encode("not-a-real-password");
    }

    public Session register(String username, String email, String password) {
        String name = lower(username), mail = lower(email);
        if (users.existsByUsername(name)) throw new ApiException(HttpStatus.CONFLICT, "USERNAME_TAKEN", "That username is taken.");
        if (users.existsByEmail(mail)) throw new ApiException(HttpStatus.CONFLICT, "EMAIL_TAKEN", "That email already has an account. Sign in instead.");
        var u = new User();
        u.username = name;
        u.email = mail;
        u.displayName = username.trim();
        u.passwordHash = passwords.encode(password);
        users.saveAndFlush(u);
        return open(u, UUID.randomUUID());
    }

    /** Usernames cannot contain '@', so one field can hold either. */
    public Session login(String identifier, String password) {
        String id = lower(identifier);
        var u = (id.contains("@") ? users.findByEmail(id) : users.findByUsername(id)).orElse(null);
        // Always hash, so response time does not reveal which accounts exist.
        boolean ok = passwords.matches(password, u == null || u.passwordHash == null ? dummyHash : u.passwordHash);
        if (u == null || u.passwordHash == null || !ok) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "BAD_CREDENTIALS", "The username or password is not right.");
        }
        requireEnabled(u);
        return open(u, UUID.randomUUID());
    }

    public Session google(String idToken) {
        var p = google.verify(idToken);
        if (p.email() == null || !p.emailVerified()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "GOOGLE_EMAIL_UNVERIFIED", "Verify your email with Google first.");
        }
        var u = users.findByGoogleSub(p.sub()).orElseGet(() -> linkOrCreate(p));
        requireEnabled(u);
        return open(u, UUID.randomUUID());
    }

    private User linkOrCreate(GoogleIdentity.Profile p) {
        String mail = lower(p.email());
        var existing = users.findByEmail(mail).orElse(null);
        if (existing != null) {
            // Someone may have registered this address without owning it. Google has now proved who owns it,
            // so an unproven password and its sessions must not survive the link.
            if (!existing.emailVerified) {
                existing.passwordHash = null;
                tokens.revokeUser(existing.id, Instant.now());
            }
            existing.googleSub = p.sub();
            existing.emailVerified = true;
            return existing;
        }
        var u = new User();
        u.email = mail;
        u.emailVerified = true;
        u.googleSub = p.sub();
        u.displayName = p.name() == null || p.name().isBlank() ? mail.substring(0, mail.indexOf('@')) : cut(p.name(), 80);
        u.username = freeUsername(mail.substring(0, mail.indexOf('@')));
        return users.saveAndFlush(u);
    }

    private String freeUsername(String base) {
        String clean = cut(base.replaceAll("[^a-z0-9_.]", ""), 22);
        if (clean.length() < 3) clean = "user" + clean;
        String candidate = clean;
        while (users.existsByUsername(candidate)) candidate = clean + Hashing.randomCode().substring(0, 6);
        return candidate;
    }

    public Session refresh(String raw) {
        var expired = new ApiException(HttpStatus.UNAUTHORIZED, "SESSION_EXPIRED", "Sign in again to continue.");
        var t = tokens.findByTokenHash(Hashing.sha256(raw)).orElseThrow(() -> expired);
        var now = Instant.now();
        if (t.expiresAt.isBefore(now)) throw expired;
        if (tokens.claim(t.id, now) == 0) {
            // A used token came back: it was copied. End every session that descends from it.
            tokens.revokeFamily(t.familyId, now);
            throw expired;
        }
        var u = users.findById(t.userId).orElseThrow(() -> expired);
        requireEnabled(u);
        return open(u, t.familyId);
    }

    public void logout(String raw) {
        tokens.findByTokenHash(Hashing.sha256(raw)).ifPresent(t -> tokens.revokeFamily(t.familyId, Instant.now()));
    }

    public void forgot(String email) {
        users.findByEmail(lower(email)).filter(u -> u.enabled).ifPresent(u -> {
            String code = Hashing.randomCode();
            var r = resets.findById(u.id).orElseGet(PasswordReset::new);
            r.userId = u.id;
            r.codeHash = Hashing.sha256(u.id + code);
            r.expiresAt = Instant.now().plus(Duration.ofMinutes(15));
            r.attempts = 0;
            resets.save(r);
            mailer.send(u.email, code);
        });
    }

    public void reset(String email, String code, String newPassword) {
        var bad = new ApiException(HttpStatus.BAD_REQUEST, "CODE_INVALID", "That code is wrong or has expired. Ask for a new one.");
        var u = users.findByEmail(lower(email)).orElseThrow(() -> bad);
        var r = resets.findById(u.id).orElseThrow(() -> bad);
        if (r.expiresAt.isBefore(Instant.now()) || r.attempts >= MAX_RESET_ATTEMPTS) throw bad;
        if (!r.codeHash.equals(Hashing.sha256(u.id + code.trim()))) {
            r.attempts++;
            throw bad;
        }
        u.passwordHash = passwords.encode(newPassword);
        u.emailVerified = true;
        resets.delete(r);
        tokens.revokeUser(u.id, Instant.now());
    }

    /** Signs out every device, then opens a new session for this one. */
    public Session changePassword(UUID id, String current, String next) {
        var u = users.findById(id).filter(x -> x.enabled)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "ACCOUNT_GONE", "This account is no longer active."));
        if (u.passwordHash == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "NO_PASSWORD", "This account signs in with Google. Use “Forgot password” to add a password.");
        }
        if (!passwords.matches(current, u.passwordHash)) throw new ApiException(HttpStatus.BAD_REQUEST, "BAD_PASSWORD", "The current password is not right.");
        u.passwordHash = passwords.encode(next);
        tokens.revokeUser(id, Instant.now());
        return open(u, UUID.randomUUID());
    }

    @Scheduled(cron = "0 30 3 * * *")
    public void cleanUp() {
        tokens.deleteExpired(Instant.now());
        resets.deleteExpired(Instant.now());
    }

    private Session open(User u, UUID family) {
        var now = Instant.now();
        u.lastSeenAt = now;
        String raw = Hashing.randomToken();
        var t = new RefreshToken();
        t.userId = u.id;
        t.familyId = family;
        t.tokenHash = Hashing.sha256(raw);
        t.expiresAt = now.plus(props.refreshTtl());
        tokens.save(t);
        var claims = JwtClaimsSet.builder().issuer(SecurityConfig.ISSUER).subject(u.id.toString()).issuedAt(now)
                .expiresAt(now.plus(props.accessTtl())).claim("role", List.of(u.role.name())).build();
        String access = jwt.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
        return new Session(access, raw, props.accessTtl().toSeconds(), UserView.of(u));
    }

    private static void requireEnabled(User u) {
        if (!u.enabled) throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_DISABLED", "This account has been turned off. Contact support.");
    }

    private static String lower(String s) {
        return s.trim().toLowerCase(Locale.ROOT);
    }

    private static String cut(String s, int n) {
        return s.length() <= n ? s : s.substring(0, n);
    }
}
