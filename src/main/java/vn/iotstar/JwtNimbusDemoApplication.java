package vn.iotstar;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class JwtNimbusDemoApplication {

    public static void main(String[] args) {
        SpringApplication.run(JwtNimbusDemoApplication.class, args);
    }
}
