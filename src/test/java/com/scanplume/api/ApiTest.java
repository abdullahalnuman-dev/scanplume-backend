package com.scanplume.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.scanplume.api.auth.GoogleIdentity;
import com.scanplume.api.auth.ResetMailer;
import com.scanplume.api.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(properties = {
        "scanplume.jwt-secret=test-secret-test-secret-test-secret", "scanplume.admin-email=boss@example.com",
        "scanplume.admin-password=boss-password", "scanplume.auth-requests-per-minute=1000"})
@AutoConfigureMockMvc
@Testcontainers
class ApiTest {
    @Container @ServiceConnection static PostgreSQLContainer db = new PostgreSQLContainer("postgres:17-alpine");
    @Autowired MockMvc mvc;
    @Autowired JsonMapper json;
    @Autowired UserRepository users;
    @MockitoBean GoogleIdentity google;
    @MockitoBean ResetMailer mailer;

    record Res(int status, JsonNode body) {}

    Res call(HttpMethod m, String path, String token, String body) throws Exception {
        var b = MockMvcRequestBuilders.request(m, "/api/v1" + path).contentType(MediaType.APPLICATION_JSON);
        if (token != null) b.header("Authorization", "Bearer " + token);
        if (body != null) b.content(body.replace('\'', '"'));
        var r = mvc.perform(b).andReturn().getResponse();
        var s = r.getContentAsString();
        return new Res(r.getStatus(), s.isBlank() ? null : json.readTree(s));
    }

    Res post(String path, String body) throws Exception { return call(HttpMethod.POST, path, null, body); }

    Res register(String name) throws Exception {
        return post("/auth/register", "{'username':'" + name + "','email':'" + name + "@example.com','password':'password1'}");
    }

    static String at(Res r, String f) { return r.body().get(f).asString(); }

    @Test void registerThenLoginWithUsernameOrEmail() throws Exception {
        var r = register("Rahim");
        assertThat(r.status()).isEqualTo(201);
        assertThat(at(call(HttpMethod.GET, "/me", at(r, "accessToken"), null), "username")).isEqualTo("rahim");
        assertThat(post("/auth/login", "{'identifier':'RAHIM','password':'password1'}").status()).isEqualTo(200);
        assertThat(post("/auth/login", "{'identifier':'rahim@example.com','password':'password1'}").status()).isEqualTo(200);
        assertThat(at(post("/auth/login", "{'identifier':'rahim','password':'wrong-one'}"), "code")).isEqualTo("BAD_CREDENTIALS");
        assertThat(at(register("rahim"), "code")).isEqualTo("USERNAME_TAKEN");
    }

    @Test void rejectsBadInputAndMissingToken() throws Exception {
        var r = post("/auth/register", "{'username':'a b','email':'x@example.com','password':'password1'}");
        assertThat(r.status()).isEqualTo(400);
        assertThat(at(r, "field")).isEqualTo("username");
        assertThat(call(HttpMethod.GET, "/me", null, null).status()).isEqualTo(401);
    }

    @Test void reusedRefreshTokenEndsTheWholeFamily() throws Exception {
        String first = at(register("karim"), "refreshToken");
        var second = post("/auth/refresh", "{'refreshToken':'" + first + "'}");
        assertThat(second.status()).isEqualTo(200);
        assertThat(post("/auth/refresh", "{'refreshToken':'" + first + "'}").status()).isEqualTo(401);
        assertThat(post("/auth/refresh", "{'refreshToken':'" + at(second, "refreshToken") + "'}").status()).isEqualTo(401);
    }

    @Test void googleLinkDropsAnUnprovenPassword() throws Exception {
        var squatter = register("victim");
        when(google.verify("tok")).thenReturn(new GoogleIdentity.Profile("sub-1", "victim@example.com", true, "Victim"));
        var r = post("/auth/google", "{'idToken':'tok'}");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().get("user").get("googleLinked").asBoolean()).isTrue();
        assertThat(post("/auth/login", "{'identifier':'victim','password':'password1'}").status()).isEqualTo(401);
        assertThat(post("/auth/refresh", "{'refreshToken':'" + at(squatter, "refreshToken") + "'}").status()).isEqualTo(401);
    }

    @Test void googleCreatesAnAccount() throws Exception {
        when(google.verify("new")).thenReturn(new GoogleIdentity.Profile("sub-2", "jo@example.com", true, "Jo"));
        var u = post("/auth/google", "{'idToken':'new'}").body().get("user");
        assertThat(u.get("username").asString()).isEqualTo("userjo");
        assertThat(u.get("hasPassword").asBoolean()).isFalse();
    }

    @Test void passwordResetWorksOnceAndLocksAfterFiveWrongCodes() throws Exception {
        String refresh = at(register("salma"), "refreshToken");
        var code = ArgumentCaptor.forClass(String.class);
        assertThat(post("/auth/password/forgot", "{'email':'nobody@example.com'}").status()).isEqualTo(204);
        assertThat(post("/auth/password/forgot", "{'email':'salma@example.com'}").status()).isEqualTo(204);
        verify(mailer).send(eq("salma@example.com"), code.capture());
        String good = "{'email':'salma@example.com','code':'" + code.getValue() + "','newPassword':'password2'}";
        assertThat(post("/auth/password/reset", good).status()).isEqualTo(204);
        assertThat(post("/auth/password/reset", good).status()).isEqualTo(400);
        assertThat(post("/auth/login", "{'identifier':'salma','password':'password2'}").status()).isEqualTo(200);
        assertThat(post("/auth/refresh", "{'refreshToken':'" + refresh + "'}").status()).isEqualTo(401);

        post("/auth/password/forgot", "{'email':'salma@example.com'}");
        verify(mailer, org.mockito.Mockito.times(2)).send(any(), code.capture());
        for (int i = 0; i < 5; i++) post("/auth/password/reset", "{'email':'salma@example.com','code':'nope','newPassword':'password3'}");
        assertThat(post("/auth/password/reset", "{'email':'salma@example.com','code':'" + code.getValue() + "','newPassword':'password3'}").status()).isEqualTo(400);
    }

    @Test void deletingTheAccountRemovesIt() throws Exception {
        String token = at(register("gone"), "accessToken");
        assertThat(call(HttpMethod.DELETE, "/me", token, null).status()).isEqualTo(204);
        assertThat(users.existsByUsername("gone")).isFalse();
        assertThat(call(HttpMethod.GET, "/me", token, null).status()).isEqualTo(401);
    }

    @Test void adminRoutesNeedAnAdmin() throws Exception {
        String user = at(register("plain"), "accessToken");
        assertThat(call(HttpMethod.GET, "/admin/stats", user, null).status()).isEqualTo(403);
        String admin = at(post("/auth/login", "{'identifier':'boss@example.com','password':'boss-password'}"), "accessToken");
        assertThat(call(HttpMethod.GET, "/admin/stats", admin, null).body().get("users").asInt()).isPositive();
        var found = call(HttpMethod.GET, "/admin/users?q=plain", admin, null).body().get("items").get(0);
        assertThat(call(HttpMethod.PUT, "/admin/users/" + found.get("id").asString() + "/enabled", admin, "{'enabled':false}").status()).isEqualTo(200);
        assertThat(call(HttpMethod.GET, "/me", user, null).status()).isEqualTo(401);
    }

    @Test void configIsPublicToReadAndGuardedToWrite() throws Exception {
        var c = call(HttpMethod.GET, "/config", null, null);
        assertThat(c.body().get("actionsBetweenInterstitials").asInt()).isEqualTo(3);
        String admin = at(post("/auth/login", "{'identifier':'boss@example.com','password':'boss-password'}"), "accessToken");
        assertThat(call(HttpMethod.PUT, "/admin/config", admin, c.body().toString()).status()).isEqualTo(200);
        var tooFast = c.body().toString().replace("\"minSecondsBetweenInterstitials\":180", "\"minSecondsBetweenInterstitials\":5");
        assertThat(call(HttpMethod.PUT, "/admin/config", admin, tooFast).status()).isEqualTo(400);
    }

    String admin() throws Exception {
        return at(post("/auth/login", "{'identifier':'boss@example.com','password':'boss-password'}"), "accessToken");
    }

    static String id(Res session) { return session.body().get("user").get("id").asString(); }

    @Test void takingAdminAccessAwayWorksAtOnce() throws Exception {
        String boss = admin();
        var second = register("second");
        String token = at(second, "accessToken"), path = "/admin/users/" + id(second);
        assertThat(call(HttpMethod.GET, "/admin/log", token, null).status()).isEqualTo(403);
        assertThat(call(HttpMethod.PUT, path + "/admin", boss, "{'admin':true}").status()).isEqualTo(200);
        assertThat(call(HttpMethod.GET, "/admin/log", token, null).status()).isEqualTo(200);
        assertThat(call(HttpMethod.PUT, path + "/admin", boss, "{'admin':false}").status()).isEqualTo(200);
        assertThat(call(HttpMethod.GET, "/admin/log", token, null).status()).isEqualTo(403);
        assertThat(call(HttpMethod.GET, "/admin/stats", null, null).status()).isEqualTo(401);
    }

    @Test void adminsCannotLockThemselvesOut() throws Exception {
        String boss = admin();
        String me = "/admin/users/" + at(call(HttpMethod.GET, "/me", boss, null), "id");
        assertThat(at(call(HttpMethod.PUT, me + "/admin", boss, "{'admin':false}"), "code")).isEqualTo("SELF_CHANGE");
        assertThat(at(call(HttpMethod.PUT, me + "/enabled", boss, "{'enabled':false}"), "code")).isEqualTo("SELF_CHANGE");
        assertThat(at(call(HttpMethod.DELETE, me, boss, null), "code")).isEqualTo("SELF_CHANGE");
    }

    @Test void premiumCanBeGivenWithAnEndAndTakenBack() throws Exception {
        String boss = admin();
        var u = register("lucky");
        String path = "/admin/users/" + id(u) + "/premium";
        assertThat(at(call(HttpMethod.PUT, path, boss, "{'premium':true,'until':'2020-01-01T00:00:00Z'}"), "code")).isEqualTo("DATE_PASSED");
        assertThat(call(HttpMethod.PUT, path, boss, "{'premium':true,'until':'2999-01-01T00:00:00Z'}").status()).isEqualTo(200);
        assertThat(at(call(HttpMethod.GET, "/me", at(u, "accessToken"), null), "plan")).isEqualTo("PREMIUM");
        assertThat(call(HttpMethod.GET, "/admin/users?plan=premium&q=lucky", boss, null).body().get("total").asInt()).isEqualTo(1);
        call(HttpMethod.PUT, path, boss, "{'premium':false}");
        assertThat(at(call(HttpMethod.GET, "/me", at(u, "accessToken"), null), "plan")).isEqualTo("FREE");
        assertThat(call(HttpMethod.GET, "/admin/users?plan=free&status=on&method=password&role=user&sort=name&q=lucky", boss, null).body().get("total").asInt()).isEqualTo(1);
    }

    @Test void anExpiredPremiumCountsAsFree() throws Exception {
        var u = register("lapsed");
        var row = users.findByUsername("lapsed").orElseThrow();
        row.plan = com.scanplume.api.user.User.Plan.PREMIUM;
        row.premiumUntil = java.time.Instant.now().minusSeconds(60);
        users.save(row);
        assertThat(call(HttpMethod.GET, "/admin/users?plan=free&q=lapsed", admin(), null).body().get("total").asInt()).isEqualTo(1);
        assertThat(call(HttpMethod.GET, "/admin/users?plan=premium&q=lapsed", admin(), null).body().get("total").asInt()).isZero();
    }

    @Test void signingOutEndsSessionsAndIsLogged() throws Exception {
        String boss = admin();
        var u = register("roamer");
        post("/auth/login", "{'identifier':'roamer','password':'password1'}");
        String path = "/admin/users/" + id(u);
        assertThat(call(HttpMethod.GET, path, boss, null).body().get("sessions").asInt()).isEqualTo(2);
        var after = call(HttpMethod.POST, path + "/sign-out", boss, null).body();
        assertThat(after.get("sessions").asInt()).isZero();
        assertThat(after.get("log").get(0).get("action").asString()).isEqualTo("SIGN_OUT");
        assertThat(after.get("log").get(0).get("admin").asString()).isEqualTo("admin");
        assertThat(post("/auth/refresh", "{'refreshToken':'" + at(u, "refreshToken") + "'}").status()).isEqualTo(401);
    }

    @Test void editingChecksTheEmail() throws Exception {
        String boss = admin();
        register("taken");
        String path = "/admin/users/" + id(register("typo"));
        assertThat(at(call(HttpMethod.PUT, path, boss, "{'displayName':'Typo','email':'taken@example.com'}"), "code")).isEqualTo("EMAIL_TAKEN");
        assertThat(call(HttpMethod.PUT, path, boss, "{'displayName':'Typo','email':'nonsense'}").status()).isEqualTo(400);
        var r = call(HttpMethod.PUT, path, boss, "{'displayName':'Fixed','email':'Fixed@Example.com'}").body();
        assertThat(r.get("user").get("email").asString()).isEqualTo("fixed@example.com");
        assertThat(r.get("log").get(0).get("detail").asString()).isEqualTo("Changed the name and email");
    }

    @Test void deletingAUserTakesTheirNameOutOfTheLog() throws Exception {
        String boss = admin();
        var u = register("leaver");
        String path = "/admin/users/" + id(u);
        call(HttpMethod.PUT, path + "/premium", boss, "{'premium':true}");
        assertThat(call(HttpMethod.GET, "/admin/log", boss, null).body().toString()).contains("leaver");
        assertThat(call(HttpMethod.DELETE, path, boss, null).status()).isEqualTo(204);
        assertThat(call(HttpMethod.GET, path, boss, null).status()).isEqualTo(404);
        assertThat(call(HttpMethod.GET, "/admin/log", boss, null).body().toString()).doesNotContain("leaver").doesNotContain(id(u)).contains("DELETE");
    }

    @Test void resetEmailNeedsEmailToBeSetUp() throws Exception {
        String boss = admin();
        String path = "/admin/users/" + id(register("forgetful")) + "/password-reset";
        assertThat(at(call(HttpMethod.POST, path, boss, null), "code")).isEqualTo("EMAIL_NOT_CONFIGURED");
        when(mailer.ready()).thenReturn(true);
        assertThat(call(HttpMethod.POST, path, boss, null).status()).isEqualTo(200);
        verify(mailer).send(eq("forgetful@example.com"), any());
    }

    @Test void changingThePasswordSignsOutOtherDevices() throws Exception {
        var u = register("careful");
        String token = at(u, "accessToken");
        assertThat(at(call(HttpMethod.POST, "/me/password", token, "{'currentPassword':'nope','newPassword':'password2'}"), "code")).isEqualTo("BAD_PASSWORD");
        var fresh = call(HttpMethod.POST, "/me/password", token, "{'currentPassword':'password1','newPassword':'password2'}");
        assertThat(fresh.status()).isEqualTo(200);
        assertThat(post("/auth/refresh", "{'refreshToken':'" + at(u, "refreshToken") + "'}").status()).isEqualTo(401);
        assertThat(post("/auth/refresh", "{'refreshToken':'" + at(fresh, "refreshToken") + "'}").status()).isEqualTo(200);
        assertThat(post("/auth/login", "{'identifier':'careful','password':'password1'}").status()).isEqualTo(401);
    }

    @Test void statsCoverEveryDayAndStatusAnswers() throws Exception {
        register("today");
        var s = call(HttpMethod.GET, "/admin/stats?days=7", admin(), null).body();
        assertThat(s.get("signUps").size()).isEqualTo(7);
        assertThat(s.get("signUps").get(6).get("count").asInt()).isPositive();
        assertThat(s.get("admins").asInt()).isPositive();
        assertThat(call(HttpMethod.GET, "/admin/status", admin(), null).body().get("databaseBytes").asLong()).isPositive();
    }

    @Test void settingsChangesAreLogged() throws Exception {
        var c = call(HttpMethod.GET, "/config", null, null).body().toString();
        assertThat(call(HttpMethod.PUT, "/admin/config", admin(), c.replace("\"graceActions\":2", "\"graceActions\":3")).status()).isEqualTo(200);
        assertThat(call(HttpMethod.GET, "/admin/log", admin(), null).body().toString()).contains("graceActions 2 to 3");
        call(HttpMethod.PUT, "/admin/config", admin(), c);
    }
}
