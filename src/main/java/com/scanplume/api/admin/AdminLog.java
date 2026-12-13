package com.scanplume.api.admin;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** A record of every change an admin makes. Never put a name, email or other personal detail in {@code detail}. */
@Component
public class AdminLog {
    public enum Action { TURN_OFF, TURN_ON, EDIT, MAKE_ADMIN, REMOVE_ADMIN, GIVE_PREMIUM, END_PREMIUM, SIGN_OUT, SEND_RESET, DELETE, SETTINGS }
    public record Entry(UUID id, Instant at, String admin, UUID targetId, String target, Action action, String detail) {}
    public record LogPage(List<Entry> items, int page, int pages, long total) {}

    private static final Duration KEEP = Duration.ofDays(365); // also stated in the privacy policy
    private static final int SIZE = 30;
    private final JdbcClient db;

    AdminLog(JdbcClient db) {
        this.db = db;
    }

    public void add(UUID admin, Action action, UUID target, String detail) {
        db.sql("insert into admin_log (id, at, admin_id, target_id, action, detail) values (?, ?, ?, ?, ?, ?)")
                .params(UUID.randomUUID(), Timestamp.from(Instant.now()), admin, target, action.name(), detail).update();
    }

    /** {@code target} null means everything. */
    public LogPage page(UUID target, int page) {
        String where = target == null ? "" : " where l.target_id = :target";
        long total = bind(db.sql("select count(*) from admin_log l" + where), target).query(Long.class).single();
        var items = bind(db.sql("""
                select l.id, l.at, a.username as admin, l.target_id, t.username as target, l.action, l.detail
                from admin_log l left join users a on a.id = l.admin_id left join users t on t.id = l.target_id
                """ + where + " order by l.at desc, l.id limit " + SIZE + " offset " + (long) page * SIZE), target)
                .query((r, i) -> new Entry(r.getObject("id", UUID.class), r.getTimestamp("at").toInstant(), r.getString("admin"),
                        r.getObject("target_id", UUID.class), r.getString("target"), Action.valueOf(r.getString("action")), r.getString("detail")))
                .list();
        return new LogPage(items, page, (int) ((total + SIZE - 1) / SIZE), total);
    }

    private static JdbcClient.StatementSpec bind(JdbcClient.StatementSpec s, UUID target) {
        return target == null ? s : s.param("target", target);
    }

    @Scheduled(cron = "0 40 3 * * *")
    @Transactional
    public void cleanUp() {
        db.sql("delete from admin_log where at < ?").param(Timestamp.from(Instant.now().minus(KEEP))).update();
    }
}
