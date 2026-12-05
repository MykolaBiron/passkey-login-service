package com.passkeylogin.jobs;

import com.passkeylogin.privacy.RetentionService;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Entry point for the {@code job} profile: run the daily privacy jobs once, then exit. */
@Component
@Profile("job")
class JobRunner implements ApplicationRunner {

    private final RetentionService retention;
    private final ConfigurableApplicationContext context;

    JobRunner(RetentionService retention, ConfigurableApplicationContext context) {
        this.retention = retention;
        this.context = context;
    }

    @Override
    public void run(ApplicationArguments args) {
        retention.purge();
        System.exit(SpringApplication.exit(context, () -> 0));
    }
}
