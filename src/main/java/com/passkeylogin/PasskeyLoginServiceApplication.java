package com.passkeylogin;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class PasskeyLoginServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(PasskeyLoginServiceApplication.class, args);
    }

}
