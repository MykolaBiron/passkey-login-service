package com.passkeylogin.account;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

/**
 * Deletes everything linked to a user. Passkeys and login events go with the user row
 * (ON DELETE CASCADE); sessions are keyed by principal name, so they are revoked explicitly.
 * DeletionCompletenessTest checks every user-linked table, including ones added later.
 */
@Service
public class AccountDeletionService {

    private static final Logger log = LoggerFactory.getLogger(AccountDeletionService.class);

    private final AppUserRepository users;
    private final SessionRevoker sessionRevoker;

    AccountDeletionService(AppUserRepository users, SessionRevoker sessionRevoker) {
        this.users = users;
        this.sessionRevoker = sessionRevoker;
    }

    @Transactional
    public void delete(UUID userId) {
        users.deleteById(userId);
        users.flush();
        int sessions = sessionRevoker.revokeAll(userId);
        log.info("account deleted: sessionsRevoked={}", sessions);
    }
}
