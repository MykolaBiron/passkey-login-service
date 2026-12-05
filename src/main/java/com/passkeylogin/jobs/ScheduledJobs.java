package com.passkeylogin.jobs;

import com.passkeylogin.privacy.RetentionService;
import net.javacrumbs.shedlock.core.LockProvider;
import net.javacrumbs.shedlock.provider.jdbctemplate.JdbcTemplateLockProvider;
import net.javacrumbs.shedlock.spring.annotation.EnableSchedulerLock;
import net.javacrumbs.shedlock.spring.annotation.SchedulerLock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * In-process schedule for long-running deployments (Compose, k3s). On Cloud Run, which scales to
 * zero, the same work runs as a Cloud Run Job instead (see {@link JobRunner}).
 */
@Configuration
@Profile("!job")
@EnableScheduling
@EnableSchedulerLock(defaultLockAtMostFor = "PT10M")
class ScheduledJobs {

    private final RetentionService retention;

    ScheduledJobs(RetentionService retention) {
        this.retention = retention;
    }

    @Bean
    LockProvider lockProvider(JdbcTemplate jdbc) {
        return new JdbcTemplateLockProvider(JdbcTemplateLockProvider.Configuration.builder()
                .withJdbcTemplate(jdbc)
                .usingDbTime()
                .build());
    }

    @Scheduled(cron = "${app.jobs.retention-cron:0 15 3 * * *}", zone = "UTC")
    @SchedulerLock(name = "retention")
    void retention() {
        retention.purge();
    }
}
