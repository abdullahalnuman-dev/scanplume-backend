package com.scanplume.api.admin;

import com.scanplume.api.admin.AdminLog.Action;
import com.scanplume.api.auth.AuthService;
import com.scanplume.api.auth.GoogleIdentity;
import com.scanplume.api.auth.RefreshTokenRepository;
import com.scanplume.api.auth.ResetMailer;
import com.scanplume.api.common.ApiException;
import com.scanplume.api.user.User;
import com.scanplume.api.user.UserRepository;
import com.scanplume.api.user.UserView;
import jakarta.persistence.EntityManager;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.lang.management.ManagementFactory;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** SecurityConfig lets only admins in, and checks that in the database on every call. Every change is written to AdminLog. */
@RestController
@RequestMapping("/api/v1/admin")
@Transactional
public class AdminController {
    record Day(LocalDate day, long count) {}
    record Stats(long users, long newThisWeek, long newLastWeek, long activeToday, long activeThisWeek, long activeThisMonth,
                 long googleLinked, long premium, long turnedOff, long admins, List<Day> signUps) {}
    record UserPage(List<UserView> items, int page, int pages, long total) {}
    record UserDetail(UserView user, boolean emailVerified, long sessions, List<AdminLog.Entry> log) {}
    record Edit(@NotBlank(message = "Enter a name.") @Size(max = 80, message = "Use 80 characters or fewer for the name.") String displayName,
                @NotBlank(message = "Enter an email.") @Email(message = "Check the email address.") @Size(max = 254) String email) {}
    record Enabled(@NotNull Boolean enabled) {}
    record Admin(@NotNull Boolean admin) {}
    /** {@code until} null means premium with no end date. */
    record Premium(@NotNull Boolean premium, Instant until) {}
    record Status(Instant startedAt, long databaseMillis, long databaseBytes, boolean emailReady, boolean googleReady) {}

    private static final Map<String, Sort> SORTS = Map.of(
            "newest", Sort.by("createdAt").descending(), "oldest", Sort.by("createdAt"),
            "active", Sort.by("lastSeenAt").descending(), "name", Sort.by("username"));

    private final UserRepository users;
    private final RefreshTokenRepository tokens;
    private final AuthService auth;
    private final AdminLog log;
    private final JdbcClient db;
    private final EntityManager em;
    private final ResetMailer mailer;
    private final GoogleIdentity google;

    AdminController(UserRepository users, RefreshTokenRepository tokens, AuthService auth, AdminLog log, JdbcClient db,
                    EntityManager em, ResetMailer mailer, GoogleIdentity google) {
        this.users = users;
        this.tokens = tokens;
        this.auth = auth;
        this.log = log;
        this.db = db;
        this.em = em;
        this.mailer = mailer;
        this.google = google;
    }

    /** Days are UTC. Days without sign-ups are included as zero. */
    @GetMapping("/stats")
    Stats stats(@RequestParam(defaultValue = "30") int days) {
        int span = Math.clamp(days, 7, 365);
        var first = LocalDate.now(ZoneOffset.UTC).minusDays(span - 1L);
        Map<LocalDate, Long> found = db.sql("""
                select cast(created_at at time zone 'UTC' as date) as day, count(*) as n from users where created_at >= ? group by 1""")
                .param(Timestamp.from(first.atStartOfDay().toInstant(ZoneOffset.UTC)))
                .query((r, i) -> new Day(r.getObject("day", LocalDate.class), r.getLong("n"))).list()
                .stream().collect(Collectors.toMap(Day::day, Day::count));
        var signUps = first.datesUntil(first.plusDays(span)).map(d -> new Day(d, found.getOrDefault(d, 0L))).toList();
        return db.sql("""
                select count(*) as users,
                  count(*) filter (where created_at > now() - interval '7 days') as week,
                  count(*) filter (where created_at > now() - interval '14 days' and created_at <= now() - interval '7 days') as week_before,
                  count(*) filter (where last_seen_at > now() - interval '1 day') as today,
                  count(*) filter (where last_seen_at > now() - interval '7 days') as seen_week,
                  count(*) filter (where last_seen_at > now() - interval '30 days') as seen_month,
                  count(google_sub) as google,
                  count(*) filter (where plan = 'PREMIUM' and (premium_until is null or premium_until > now())) as premium,
                  count(*) filter (where not enabled) as turned_off,
                  count(*) filter (where role = 'ADMIN') as admins
                from users""")
                .query((r, i) -> new Stats(r.getLong("users"), r.getLong("week"), r.getLong("week_before"), r.getLong("today"),
                        r.getLong("seen_week"), r.getLong("seen_month"), r.getLong("google"), r.getLong("premium"),
                        r.getLong("turned_off"), r.getLong("admins"), signUps)).single();
    }

    /** Filters: status on|off, plan free|premium, method google|password, role admin|user. Empty means all. */
    @GetMapping("/users")
    UserPage list(@RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "") String status,
                  @RequestParam(defaultValue = "") String plan, @RequestParam(defaultValue = "") String method,
                  @RequestParam(defaultValue = "") String role, @RequestParam(defaultValue = "newest") String sort,
                  @RequestParam(defaultValue = "0") int page) {
        var order = SORTS.getOrDefault(sort, SORTS.get("newest")).and(Sort.by("id"));
        var p = users.search(q.trim().toLowerCase(Locale.ROOT), status, plan, method, role, Instant.now(), PageRequest.of(Math.max(page, 0), 25, order));
        return new UserPage(p.map(UserView::of).getContent(), p.getNumber(), p.getTotalPages(), p.getTotalElements());
    }

    @GetMapping("/users/{id}")
    UserDetail detail(@PathVariable UUID id) {
        return detailOf(find(id));
    }

    @PutMapping("/users/{id}")
    UserDetail edit(@PathVariable UUID id, @Valid @RequestBody Edit b, @AuthenticationPrincipal Jwt me) {
        var u = find(id);
        String name = b.displayName().trim(), mail = b.email().trim().toLowerCase(Locale.ROOT);
        boolean newMail = !mail.equals(u.email);
        if (newMail && users.existsByEmail(mail)) throw new ApiException(HttpStatus.CONFLICT, "EMAIL_TAKEN", "Another account uses that email.");
        if (!newMail && name.equals(u.displayName)) return detailOf(u);
        String what = newMail ? name.equals(u.displayName) ? "email" : "name and email" : "name";
        u.displayName = name;
        u.email = mail;
        if (newMail) u.emailVerified = false; // nobody has proved they own the new address
        return done(me, Action.EDIT, u, "Changed the " + what);
    }

    @PutMapping("/users/{id}/enabled")
    UserDetail enabled(@PathVariable UUID id, @Valid @RequestBody Enabled b, @AuthenticationPrincipal Jwt me) {
        var u = other(id, me, "You cannot turn off your own account.");
        u.enabled = b.enabled();
        if (!u.enabled) tokens.revokeUser(id, Instant.now());
        return done(me, u.enabled ? Action.TURN_ON : Action.TURN_OFF, u, "");
    }

    @PutMapping("/users/{id}/admin")
    UserDetail admin(@PathVariable UUID id, @Valid @RequestBody Admin b, @AuthenticationPrincipal Jwt me) {
        var u = other(id, me, "You cannot change your own admin access. Ask another admin.");
        u.role = b.admin() ? User.Role.ADMIN : User.Role.USER;
        return done(me, b.admin() ? Action.MAKE_ADMIN : Action.REMOVE_ADMIN, u, "");
    }

    @PutMapping("/users/{id}/premium")
    UserDetail premium(@PathVariable UUID id, @Valid @RequestBody Premium b, @AuthenticationPrincipal Jwt me) {
        var u = find(id);
        if (b.premium() && b.until() != null && !b.until().isAfter(Instant.now())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "DATE_PASSED", "Choose an end date in the future.");
        }
        u.plan = b.premium() ? User.Plan.PREMIUM : User.Plan.FREE;
        u.premiumUntil = b.premium() ? b.until() : null;
        return done(me, b.premium() ? Action.GIVE_PREMIUM : Action.END_PREMIUM, u,
                !b.premium() ? "" : b.until() == null ? "No end date" : "Until " + b.until().atZone(ZoneOffset.UTC).toLocalDate());
    }

    @PostMapping("/users/{id}/sign-out")
    UserDetail signOut(@PathVariable UUID id, @AuthenticationPrincipal Jwt me) {
        var u = find(id);
        tokens.revokeUser(id, Instant.now());
        return done(me, Action.SIGN_OUT, u, "");
    }

    @PostMapping("/users/{id}/password-reset")
    UserDetail sendReset(@PathVariable UUID id, @AuthenticationPrincipal Jwt me) {
        var u = find(id);
        if (!mailer.ready()) throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED", "Email is not set up on this server.");
        if (!u.enabled) throw new ApiException(HttpStatus.BAD_REQUEST, "ACCOUNT_DISABLED", "Turn the account on first.");
        auth.forgot(u.email);
        return done(me, Action.SEND_RESET, u, "");
    }

    @DeleteMapping("/users/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@PathVariable UUID id, @AuthenticationPrincipal Jwt me) {
        users.delete(other(id, me, "You cannot delete your own account here."));
        log.add(UUID.fromString(me.getSubject()), Action.DELETE, null, "");
    }

    @GetMapping("/log")
    AdminLog.LogPage log(@RequestParam(defaultValue = "0") int page) {
        return log.page(null, Math.max(page, 0));
    }

    @GetMapping("/status")
    Status status() {
        db.sql("select 1").query(Integer.class).single(); // opens the connection, so the next line times only the round trip
        long start = System.nanoTime();
        long bytes = db.sql("select pg_database_size(current_database())").query(Long.class).single();
        long millis = Duration.ofNanos(System.nanoTime() - start).toMillis();
        return new Status(Instant.ofEpochMilli(ManagementFactory.getRuntimeMXBean().getStartTime()), millis, bytes, mailer.ready(), google.ready());
    }

    private User find(UUID id) {
        return users.findById(id).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "NOT_FOUND", "This account no longer exists."));
    }

    /** Admins cannot lock themselves out, so there is always at least one left. */
    private User other(UUID id, Jwt me, String refusal) {
        if (id.toString().equals(me.getSubject())) throw new ApiException(HttpStatus.BAD_REQUEST, "SELF_CHANGE", refusal);
        return find(id);
    }

    private UserDetail done(Jwt me, Action action, User u, String detail) {
        log.add(UUID.fromString(me.getSubject()), action, u.id, detail);
        return detailOf(u);
    }

    private UserDetail detailOf(User u) {
        em.flush();
        return new UserDetail(UserView.of(u), u.emailVerified, tokens.countActive(u.id, Instant.now()), log.page(u.id, 0).items());
    }
}
