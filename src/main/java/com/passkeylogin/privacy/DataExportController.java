package com.passkeylogin.privacy;

import com.passkeylogin.security.CurrentUser;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class DataExportController {

    private final DataExportService exports;

    DataExportController(DataExportService exports) {
        this.exports = exports;
    }

    @GetMapping("/api/account/export")
    ResponseEntity<DataExportService.Export> export() {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename("my-passkey-login-data.json").build().toString())
                .cacheControl(CacheControl.noStore())
                .body(exports.export(CurrentUser.require()));
    }
}
