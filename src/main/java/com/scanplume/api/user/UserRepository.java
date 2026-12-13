package com.scanplume.api.user;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface UserRepository extends JpaRepository<User, UUID> {
    Optional<User> findByEmail(String email);
    Optional<User> findByUsername(String username);
    Optional<User> findByGoogleSub(String sub);
    boolean existsByEmail(String email);
    boolean existsByUsername(String username);
    boolean existsByIdAndRoleAndEnabledTrue(UUID id, User.Role role);

    @Query("""
            select u from User u where (:q = '' or locate(:q, u.username) > 0 or locate(:q, u.email) > 0 or locate(:q, lower(u.displayName)) > 0)
              and (:status = '' or (:status = 'on' and u.enabled = true) or (:status = 'off' and u.enabled = false))
              and (:method = '' or (:method = 'google' and u.googleSub is not null) or (:method = 'password' and u.passwordHash is not null))
              and (:role = '' or (:role = 'admin' and u.role = ADMIN) or (:role = 'user' and u.role = USER))
              and (:plan = '' or (:plan = 'premium' and u.plan = PREMIUM and (u.premiumUntil is null or u.premiumUntil > :now))
                or (:plan = 'free' and (u.plan = FREE or u.premiumUntil <= :now)))""")
    Page<User> search(String q, String status, String plan, String method, String role, Instant now, Pageable page);
}
