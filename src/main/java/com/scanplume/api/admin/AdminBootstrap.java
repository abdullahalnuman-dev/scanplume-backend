package com.scanplume.api.admin;

import com.scanplume.api.common.AppProperties;
import com.scanplume.api.user.User;
import com.scanplume.api.user.UserRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/** Creates the first admin from ADMIN_EMAIL and ADMIN_PASSWORD. Does nothing once that email exists. */
@Component
class AdminBootstrap implements ApplicationRunner {
    private final AppProperties props;
    private final UserRepository users;
    private final PasswordEncoder passwords;

    AdminBootstrap(AppProperties props, UserRepository users, PasswordEncoder passwords) {
        this.props = props;
        this.users = users;
        this.passwords = passwords;
    }

    @Override
    public void run(ApplicationArguments args) {
        String email = props.adminEmail() == null ? "" : props.adminEmail().trim().toLowerCase();
        if (email.isBlank() || props.adminPassword() == null || props.adminPassword().isBlank() || users.existsByEmail(email)) return;
        var u = new User();
        u.email = email;
        u.emailVerified = true;
        u.username = users.existsByUsername("admin") ? "admin." + u.id.toString().substring(0, 8) : "admin";
        u.displayName = "Admin";
        u.role = User.Role.ADMIN;
        u.passwordHash = passwords.encode(props.adminPassword());
        users.save(u);
    }
}
