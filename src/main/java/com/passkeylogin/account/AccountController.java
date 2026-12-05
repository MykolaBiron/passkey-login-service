package com.passkeylogin.account;

import com.passkeylogin.security.CurrentUser;
import com.passkeylogin.security.SessionAuthenticator;
import com.passkeylogin.web.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.UUID;

@RestController
@RequestMapping("/api/account")
class AccountController {

    record EmailRequest(@Email @Size(max = 254) String email) {
    }

    record RenameRequest(@NotBlank @Size(max = 64) String nickname) {
    }

    /** Deleting the account needs a passkey check this recent, not just a valid session. */
    static final Duration STEP_UP_WINDOW = Duration.ofMinutes(5);

    private final AccountService accounts;
    private final AccountDeletionService deletion;
    private final SessionRevoker sessionRevoker;
    private final SessionAuthenticator sessionAuthenticator;

    AccountController(AccountService accounts, AccountDeletionService deletion, SessionRevoker sessionRevoker,
                      SessionAuthenticator sessionAuthenticator) {
        this.accounts = accounts;
        this.deletion = deletion;
        this.sessionRevoker = sessionRevoker;
        this.sessionAuthenticator = sessionAuthenticator;
    }

    @GetMapping
    AccountService.AccountView account() {
        return accounts.view(CurrentUser.require());
    }

    @PutMapping("/email")
    ResponseEntity<Void> setEmail(@Valid @RequestBody EmailRequest body) {
        accounts.setEmail(CurrentUser.require(), body.email());
        return ResponseEntity.noContent().build();
    }

    @PatchMapping("/passkeys/{id}")
    ResponseEntity<Void> rename(@PathVariable UUID id, @Valid @RequestBody RenameRequest body) {
        accounts.renamePasskey(CurrentUser.require(), id, body.nickname());
        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("/passkeys/{id}")
    ResponseEntity<Void> remove(@PathVariable UUID id) {
        accounts.removePasskey(CurrentUser.require(), id);
        return ResponseEntity.noContent().build();
    }

    /** Signs the user out on every device, including this one. */
    @PostMapping("/signout-all")
    ResponseEntity<Void> signOutEverywhere(HttpServletRequest request) {
        sessionRevoker.revokeAll(CurrentUser.require());
        endCurrentSession(request);
        return ResponseEntity.noContent().build();
    }

    /** Irreversibly deletes the account and everything linked to it. */
    @DeleteMapping
    ResponseEntity<Void> deleteAccount(HttpServletRequest request) {
        if (!sessionAuthenticator.authenticatedWithin(request.getSession(false), STEP_UP_WINDOW)) {
            throw new ApiException(HttpStatus.FORBIDDEN, "step_up_required");
        }
        deletion.delete(CurrentUser.require());
        endCurrentSession(request);
        return ResponseEntity.noContent().build();
    }

    static void endCurrentSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
    }
}
