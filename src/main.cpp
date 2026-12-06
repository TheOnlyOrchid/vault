#include "password_screen.hpp"
#include "vault_location.hpp"
#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include "secure_memory.hpp"
#include "secret_string.hpp"
#include <GLFW/glfw3.h>
#include <cstdio>
#include <filesystem>
#include <cstring>
#include <iostream>
#include <vector>

static void glfw_error_callback(int error, const char* description) {
    fprintf(stderr, "GLFW Error %d: %s\n", error, description);
}

int main(int argc, char** argv) try {
    const auto path = passwordVaultPath(argc, argv);
    VaultSessionLock instance(path);

    glfwSetErrorCallback(glfw_error_callback);
    if (!glfwInit())
        return 1;

    constexpr auto glsl_version = "#version 130";
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);

    GLFWwindow* window = glfwCreateWindow(800, 600, "Vault Passwords", NULL, NULL);
    if (window == nullptr)
        return 1;
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO(); (void)io;

    ImGui::StyleColorsDark();
    auto& style = ImGui::GetStyle();
    style.FrameRounding = 4;
    style.FramePadding = ImVec2(9,6);
    style.WindowPadding = ImVec2(16,14);
    style.ItemSpacing = ImVec2(8,7);
#ifdef _WIN32
    const char* systemRoot = std::getenv("WINDIR");
    const auto font = systemRoot ? std::filesystem::path(systemRoot)/"Fonts/segoeui.ttf" : std::filesystem::path{};
#else
    const auto font = std::filesystem::path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf");
#endif
    if (std::filesystem::is_regular_file(font)) io.Fonts->AddFontFromFileTTF(font.string().c_str(),17);


    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init(glsl_version);

    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    PasswordScreen screen(path);
    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();
        screen.draw();
        ImGui::Render();
        int display_w, display_h;
        glfwGetFramebufferSize(window, &display_w, &display_h);
        glViewport(0, 0, display_w, display_h);
        glClearColor(0.45f, 0.55f, 0.60f, 1.00f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(window);
    }

    screen.close();
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();

    glfwDestroyWindow(window);
    glfwTerminate();

    return 0;
} catch (const std::exception& e) { std::cerr << e.what() << "\n"; return 1; }
