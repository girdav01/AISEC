"""CrewAI integration example."""

from secureai_framework.integrations import SecureCrewAIAdapter
from secureai_framework import SecurityConfig


def main():
    """CrewAI integration example."""

    # 1. Create security configuration
    config = SecurityConfig(
        security_level="high",
        enable_all_protections=True
    )

    # 2. Create your CrewAI crew
    # Note: This requires crewai package installed
    #
    # from crewai import Agent, Task, Crew
    #
    # agent = Agent(
    #     role='Security Analyst',
    #     goal='Analyze security threats',
    #     backstory='Expert in cybersecurity',
    #     verbose=True
    # )
    #
    # task = Task(
    #     description='Analyze the security of the system',
    #     agent=agent
    # )
    #
    # crew = Crew(
    #     agents=[agent],
    #     tasks=[task],
    #     verbose=True
    # )

    # 3. Wrap with SecureAI
    # secure_crew = SecureCrewAIAdapter(
    #     crew=crew,
    #     security_config=config,
    #     name="secure-crew"
    # )

    # 4. Execute with security
    # result = secure_crew.kickoff(
    #     inputs={"topic": "AI Security"},
    #     user_id="user123"
    # )
    #
    # print(f"Result: {result}")

    print("SecureCrewAI integration ready")
    print("Note: Install crewai package for full functionality")


if __name__ == "__main__":
    main()
