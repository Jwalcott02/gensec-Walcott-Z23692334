import os
import readline
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnableParallel

from langchain_google_genai import ChatGoogleGenerativeAI

# fau-gensec changes:
from langchain_chroma import Chroma
from langchain_google_vertexai import VertexAIEmbeddings
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.chat_history import InMemoryChatMessageHistory
from langchain_core.runnables.history import RunnableWithMessageHistory
llm = ChatGoogleGenerativeAI(model=os.getenv("GOOGLE_MODEL"))

# Open the persisted vector database and create a retriever from it.
vectorstore = Chroma(
     persist_directory="./rag_data/.chromadb",
     embedding_function=VertexAIEmbeddings(
         model_name="gemini-embedding-001",
         project=os.getenv("GOOGLE_CLOUD_PROJECT"),
         location="us-west1"
     )
)

retriever = vectorstore.as_retriever()

# Use a custom chat prompt template containing instructions and history placeholder.
prompt = ChatPromptTemplate.from_messages([
    ("system", """You are an assistant for question-answering tasks.
Use the following pieces of retrieved context to answer the question.
If you don't know the answer, just say that you don't know.
Use three sentences maximum and keep the answer concise.

Context: {context}"""),
    MessagesPlaceholder("history"),
    ("human", "{question}"),
])



# Store for session histories
store = {}

def get_session_history(session_id: str):
    if session_id not in store:
        store[session_id] = InMemoryChatMessageHistory()
    return store[session_id]

def extract_sources(docs):
    """Extract unique sources from metadata."""
    return list(sorted(set(doc.metadata.get("source", "Unknown") for doc in docs)))

def format_docs(docs):
    """Join retrieved document contents into one prompt context string."""
    return "\n\n".join(doc.page_content for doc in docs)

# Pipeline step to ensure document retrieval executes exactly once.
retrieve_and_process = RunnableParallel(
    docs=lambda x: retriever.invoke(x["question"]),
    question=lambda x: x["question"],
    history=lambda x: x["history"]
)

answer_chain = (
    RunnableParallel(
        context=lambda x: format_docs(x["docs"]),
        question=lambda x: x["question"],
        history=lambda x: x["history"]
    )
    | prompt
    | llm
    | StrOutputParser()
)

full_inner_chain = retrieve_and_process | RunnableParallel(
    answer=answer_chain,
    sources=lambda x: extract_sources(x["docs"])
)

rag_chain = RunnableWithMessageHistory(
    full_inner_chain,
    get_session_history,
    input_messages_key="question",
    history_messages_key="history",
    output_messages_key="answer"
)

print("Welcome to my RAG application.  Ask me a question and I will answer it from the documents in my database shown below")
# Iterate over documents and dump metadata
document_data_sources = set()
for doc_metadata in retriever.vectorstore.get()['metadatas']:
    # Collect unique source names so the user can see what can be queried.
    document_data_sources.add(doc_metadata['source']) 
for doc in document_data_sources:
    print(f"  {doc}")

while True:
    line = input("llm>> ")
    if line:
        # Answer each question using the retrieval-augmented chain.
        result = rag_chain.invoke(
            {"question": line},
            config={"configurable": {"session_id": "default"}}
        )
        print("Answer:", result["answer"])
        print("Sources:", ", ".join(result["sources"]))
    else:
        break
