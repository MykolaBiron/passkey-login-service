package com.passkeylogin.account;

import com.passkeylogin.security.CurrentUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Lets the SPA find out whether it is signed in; also hands out the CSRF cookie on first load. */
@RestController
class SessionController {

    record SessionState(boolean signedIn) {
    }

    @GetMapping("/api/session")
    SessionState session() {
        return new SessionState(CurrentUser.id().isPresent());
    }
}
