package com.passkeylogin;

import org.springframework.boot.SpringApplication;

public class TestPasskeyLoginServiceApplication {

    public static void main(String[] args) {
        SpringApplication.from(PasskeyLoginServiceApplication::main).with(TestcontainersConfiguration.class).run(args);
    }

}
