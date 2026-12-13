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
    long countByCreatedAtAfter(Instant t);
    long countByLastSeenAtAfter(Instant t);
    long countByGoogleSubNotNull();

    @Query("select u from User u where u.username like concat('%', :q, '%') or u.email like concat('%', :q, '%')")
    Page<User> search(String q, Pageable page);
}
