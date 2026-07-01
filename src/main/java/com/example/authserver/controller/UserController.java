package com.example.authserver.controller;

import com.example.authserver.model.dto.UserProfileResponse;
import com.example.authserver.model.entity.User;
import com.example.authserver.security.JwtPrincipal;
import com.example.authserver.service.UserService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @GetMapping("/me")
    public ResponseEntity<UserProfileResponse> me(@AuthenticationPrincipal JwtPrincipal principal) {
        User user = userService.getById(principal.userId());
        UserProfileResponse response = UserProfileResponse.builder()
                .id(user.getId())
                .email(user.getEmail())
                .roles(user.getRoles())
                .build();
        return ResponseEntity.ok(response);
    }
}
